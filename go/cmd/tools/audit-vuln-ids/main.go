// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package main audits existing Vulnerability IDs and source prefixes in Datastore and GCS.
package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"

	"cloud.google.com/go/datastore"
	"cloud.google.com/go/storage"
	osvdatastore "github.com/google/osv.dev/go/internal/database/datastore"
	"github.com/google/osv.dev/go/internal/gcs"
	"github.com/google/osv.dev/go/internal/osvutil/schema"
	"github.com/google/osv.dev/go/internal/sharding"
	"github.com/google/osv.dev/go/logger"
	"golang.org/x/sync/errgroup"
	"google.golang.org/api/option"
)

const (
	gcsProtoPrefix           = "all/pb/"
	defaultBreakdownPrefixes = "{0..9},{A..Z},{a..z},CVE-201{0..9},CVE-202{0..6},GHSA-{{0..9},{a..z}},CGA-{{0..9},{a..z}},MAL-202{2..6}"
)

type findingKind string

const (
	findingInvalidDatastoreID findingKind = "invalid_datastore_id"
	findingInvalidGCSID       findingKind = "invalid_gcs_id"
	findingUnexpectedGCSPath  findingKind = "unexpected_gcs_object"
	findingMissingSourceID    findingKind = "missing_source_id"
	findingInvalidSourceID    findingKind = "invalid_source_id"
	findingUnknownSource      findingKind = "unknown_source"
	findingPrefixMismatch     findingKind = "prefix_mismatch"
)

type finding struct {
	Kind   findingKind
	ID     string
	Detail string
}

func (f finding) isInvalidID() bool {
	return f.Kind == findingInvalidDatastoreID ||
		f.Kind == findingInvalidGCSID ||
		f.Kind == findingUnexpectedGCSPath
}

func defaultBucketForProject(project string) string {
	switch project {
	case "oss-vdb":
		return "osv-vulnerabilities"
	case "oss-vdb-test":
		return "osv-test-vulnerabilities"
	case "private-osv":
		return "private-osv-vulnerabilities"
	default:
		return ""
	}
}

func checkDatastoreID(id string) *finding {
	if !schema.IsValidID(id) {
		return &finding{
			Kind:   findingInvalidDatastoreID,
			ID:     id,
			Detail: "key fails schema.IsValidID",
		}
	}

	return nil
}

func checkDatastoreSource(id, sourceID string, sourcePrefixes map[string][]string) *finding {
	source, path, ok := strings.Cut(sourceID, ":")
	if !ok || source == "" || path == "" {
		return &finding{
			Kind:   findingInvalidSourceID,
			ID:     id,
			Detail: fmt.Sprintf("malformed source_id=%q", sourceID),
		}
	}
	prefixes, known := sourcePrefixes[source]
	if !known {
		if source == "oss-fuzz" {
			// Legacy OSS-Fuzz source_id format ("oss-fuzz:<testcase_id>").
			if !strings.HasPrefix(id, "OSV-") {
				return &finding{
					Kind:   findingPrefixMismatch,
					ID:     id,
					Detail: fmt.Sprintf("source=%q expected prefix [OSV-]", source),
				}
			}

			return nil
		}

		return &finding{
			Kind:   findingUnknownSource,
			ID:     id,
			Detail: fmt.Sprintf("source=%q not found in SourceRepository", source),
		}
	}
	if !schema.HasValidPrefix(id, prefixes) {
		return &finding{
			Kind:   findingPrefixMismatch,
			ID:     id,
			Detail: fmt.Sprintf("source=%q allowed_prefixes=%v", source, prefixes),
		}
	}

	return nil
}

func checkGCSObject(objName string) *finding {
	rel, ok := strings.CutPrefix(objName, gcsProtoPrefix)
	if !ok || !strings.HasSuffix(rel, ".pb") {
		return &finding{
			Kind:   findingUnexpectedGCSPath,
			ID:     objName,
			Detail: "object under all/pb/ does not end with .pb",
		}
	}
	id := strings.TrimSuffix(rel, ".pb")
	if !schema.IsValidID(id) {
		return &finding{
			Kind:   findingInvalidGCSID,
			ID:     id,
			Detail: fmt.Sprintf("object=%q fails schema.IsValidID", objName),
		}
	}

	return nil
}

type auditConfig struct {
	project           string
	bucket            string
	checkPrefixes     bool
	skipDatastore     bool
	skipGCS           bool
	breakdownPrefixes string
}

func runAudit(ctx context.Context, cfg auditConfig) error {
	keyShards := sharding.ParseBreakdownPrefixes(cfg.breakdownPrefixes)
	gcsBreakdowns := sharding.ExpandBreakdownPrefixes(cfg.breakdownPrefixes)

	var (
		mu        sync.Mutex
		findings  []finding
		dsCount   int64
		gcsCount  int64
		addResult = func(f *finding) {
			if f == nil {
				return
			}
			mu.Lock()
			findings = append(findings, *f)
			mu.Unlock()
		}
	)

	g, ctx := errgroup.WithContext(ctx)

	if !cfg.skipDatastore {
		g.Go(func() error {
			dsClient, err := datastore.NewClient(ctx, cfg.project)
			if err != nil {
				return fmt.Errorf("failed to create Datastore client for %s: %w", cfg.project, err)
			}
			defer dsClient.Close()

			sourcePrefixes := make(map[string][]string)
			if cfg.checkPrefixes {
				for repo, err := range osvdatastore.NewSourceRepositoryStore(dsClient).All(ctx) {
					if err != nil {
						return fmt.Errorf("failed to list SourceRepository entities: %w", err)
					}
					sourcePrefixes[repo.Name] = repo.IDPrefixes
				}
				logger.InfoContext(ctx, "loaded SourceRepository definitions",
					slog.String("project", cfg.project),
					slog.Int("sources", len(sourcePrefixes)))
			}

			allKeys := make(map[string]struct{})
			err = sharding.RunShardedQuery[datastore.PropertyList](
				ctx,
				dsClient,
				keyShards,
				func(shard sharding.KeyShard) *datastore.Query {
					q := datastore.NewQuery("Vulnerability").KeysOnly()
					return sharding.ApplyNameKeyFilter(q, "Vulnerability", shard)
				},
				func(key *datastore.Key, _ *datastore.PropertyList) {
					dsCount++
					id := key.Name
					if key.Name == "" && key.ID != 0 {
						id = fmt.Sprintf("<int64:%d>", key.ID)
					}
					allKeys[id] = struct{}{}
					addResult(checkDatastoreID(id))
				},
			)
			if err != nil {
				return fmt.Errorf("datastore keys scan failed: %w", err)
			}

			if cfg.checkPrefixes {
				sourceNames := make([]string, 0, len(sourcePrefixes)+1)
				for name := range sourcePrefixes {
					sourceNames = append(sourceNames, name+":")
				}
				sourceNames = append(sourceNames, "oss-fuzz:")
				sourceShards := sharding.ParseBreakdownPrefixes(strings.Join(sourceNames, ","))

				projectedKeys := make(map[string]struct{}, len(allKeys))
				err = sharding.RunShardedQuery[osvdatastore.Vulnerability](
					ctx,
					dsClient,
					sourceShards,
					func(shard sharding.KeyShard) *datastore.Query {
						q := datastore.NewQuery("Vulnerability").Project("source_id")
						if shard.Start != "" {
							q = q.FilterField("source_id", ">=", shard.Start)
						}
						if shard.End != "" {
							q = q.FilterField("source_id", "<", shard.End)
						}

						return q
					},
					func(key *datastore.Key, ent *osvdatastore.Vulnerability) {
						projectedKeys[key.Name] = struct{}{}
						addResult(checkDatastoreSource(key.Name, ent.SourceID, sourcePrefixes))
					},
				)
				if err != nil {
					return fmt.Errorf("datastore source_id projection scan failed: %w", err)
				}
				for id := range allKeys {
					if _, ok := projectedKeys[id]; !ok {
						addResult(&finding{
							Kind:   findingMissingSourceID,
							ID:     id,
							Detail: "Vulnerability entity has no indexed source_id",
						})
					}
				}
			}

			return nil
		})
	}

	if !cfg.skipGCS {
		g.Go(func() error {
			opts := []option.ClientOption{option.WithTelemetryDisabled()}
			if cfg.bucket == "osv-vulnerabilities" {
				opts = append(opts, option.WithoutAuthentication())
			}
			storageClient, err := storage.NewClient(ctx, opts...)
			if err != nil {
				return fmt.Errorf("failed to create GCS client: %w", err)
			}
			defer storageClient.Close()

			bucket := storageClient.Bucket(cfg.bucket)
			if cfg.project != "" && cfg.bucket != "osv-vulnerabilities" {
				bucket = bucket.UserProject(cfg.project)
			}
			var localCount int64
			for objName, err := range gcs.ObjectsFastStream(ctx, bucket, gcsProtoPrefix, gcsBreakdowns) {
				if err != nil {
					return fmt.Errorf("failed listing gs://%s/%s: %w", cfg.bucket, gcsProtoPrefix, err)
				}
				localCount++
				addResult(checkGCSObject(objName))
			}
			mu.Lock()
			gcsCount = localCount
			mu.Unlock()

			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return err
	}

	slices.SortFunc(findings, func(a, b finding) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}

		return cmp.Compare(a.ID, b.ID)
	})

	counts := make(map[findingKind]int)
	invalidIDCount := 0
	for _, f := range findings {
		counts[f.Kind]++
		if f.isInvalidID() {
			invalidIDCount++
		}
		fmt.Printf("[%s] id=%q %s\n", f.Kind, f.ID, f.Detail)
	}

	fmt.Printf(
		"\nAudit summary (project=%s, bucket=%s):\n"+
			"  Datastore Vulnerability keys scanned: %d\n"+
			"  GCS all/pb/ objects scanned:          %d\n"+
			"  Invalid ID findings:                  %d\n"+
			"  Source/prefix findings:               %d\n",
		cfg.project,
		cfg.bucket,
		dsCount,
		gcsCount,
		invalidIDCount,
		len(findings)-invalidIDCount,
	)
	for kind, n := range counts {
		fmt.Printf("    - %s: %d\n", kind, n)
	}

	if invalidIDCount > 0 {
		return fmt.Errorf("found %d invalid vulnerability IDs", invalidIDCount)
	}

	return nil
}

func run() int {
	logger.InitGlobalLogger()
	defer logger.Close()

	project := flag.String("project", "oss-vdb-test", "GCP project ID (e.g. oss-vdb-test, oss-vdb, private-osv)")
	bucket := flag.String("bucket", "", "GCS vulnerabilities bucket name (defaults based on -project)")
	checkPrefixes := flag.Bool("check-prefixes", true, "Also verify Vulnerability.source_id against SourceRepository db_prefix")
	skipDatastore := flag.Bool("skip-datastore", false, "Skip scanning Datastore Vulnerability entities")
	skipGCS := flag.Bool("skip-gcs", false, "Skip scanning GCS all/pb/ objects")
	breakdownPrefixes := flag.String("breakdown-prefixes", defaultBreakdownPrefixes, "Comma-separated brace-expandable shard prefixes")
	flag.Parse()

	resolvedBucket := cmp.Or(*bucket, defaultBucketForProject(*project))
	if !*skipGCS && resolvedBucket == "" {
		logger.Error("GCS bucket could not be inferred from -project; pass -bucket or -skip-gcs", slog.String("project", *project))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runAudit(ctx, auditConfig{
		project:           *project,
		bucket:            resolvedBucket,
		checkPrefixes:     *checkPrefixes,
		skipDatastore:     *skipDatastore,
		skipGCS:           *skipGCS,
		breakdownPrefixes: *breakdownPrefixes,
	}); err != nil {
		logger.ErrorContext(ctx, "audit failed", slog.Any("error", err))
		return 1
	}

	return 0
}

func main() {
	os.Exit(run())
}
