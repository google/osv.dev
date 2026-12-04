// osv-linter-worker
//
// # Worker for osv-linter
//
// This worker is responsible for running osv-linter and uploading the results to GCS.
// It also writes the results to Datastore.
//
// Usage:
//
//	go run main.go -work-dir=/tmp -local-data=/path/to/all.zip -linter-bin=osv-linter -dry-run=true
//
// Options:
//
//	work-dir: Working directory
//	local-data: Path to local all.zip or directory containing OSV data
//	linter-bin: Path to osv-linter binary
//	suppressions-file: Optional path to custom linter suppressions YAML
//	dry-run: Dry run mode (no GCS upload or Datastore writes)
//	parallel: Number of parallel osv-linter workers
//	project: GCP project ID (overrides GOOGLE_CLOUD_PROJECT)
//	datastore-database: Datastore database ID (overrides DATASTORE_DATABASE_ID)
//	vuln-bucket: GCS bucket containing vulnerability exports (overrides OSV_VULNERABILITIES_BUCKET)
//	linter-bucket: GCS bucket for linter results (overrides OSV_LINTER_BUCKET)
//
// Environment variables:
//
//	GOOGLE_CLOUD_PROJECT: GCP project ID (falls back to GCP_PROJECT or "oss-vdb-test")
//	DATASTORE_DATABASE_ID: Datastore database ID (defaults to "" for default database)
//	OSV_VULNERABILITIES_BUCKET: GCS bucket containing vulnerability exports (defaults to "osv-test-vulnerabilities")
//	OSV_LINTER_BUCKET: GCS bucket for linter results (defaults to "osv-test-public-import-logs")
package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"cloud.google.com/go/datastore"
	"cloud.google.com/go/storage"
	db "github.com/google/osv.dev/go/internal/database/datastore"
	"github.com/google/osv.dev/go/internal/linter"
	internalmodels "github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/logger"
	"golang.org/x/sync/errgroup"
)

const (
	defaultGCPProject         = "oss-vdb-test"
	defaultVulnBucket         = "osv-test-vulnerabilities"
	defaultLinterExportBucket = "osv-test-public-import-logs"
	zipFilePath               = "all.zip"
	linterResultDir           = "linter-result"
	maxConcurrency            = 32 // Adjust based on machine limits
	batchSize                 = 500
)

var errorCodeMapping = map[string]internalmodels.ImportFindings{
	"SCH:001": internalmodels.ImportFindingsInvalidJSON,
	"REC:001": internalmodels.ImportFindingsInvalidRecord,
	"REC:002": internalmodels.ImportFindingsInvalidAliases,
	"REC:003": internalmodels.ImportFindingsInvalidUpstream,
	"REC:004": internalmodels.ImportFindingsInvalidRelated,
	"RNG:001": internalmodels.ImportFindingsInvalidRange,
	"RNG:002": internalmodels.ImportFindingsInvalidRange,
	"PKG:001": internalmodels.ImportFindingsInvalidPackage,
	"PKG:002": internalmodels.ImportFindingsInvalidVersion,
	"PKG:003": internalmodels.ImportFindingsInvalidPURL,
}

type linterFinding struct {
	Code             string `json:"Code"`
	Message          string `json:"Message"`
	Suppressed       bool   `json:"Suppressed,omitempty"`
	SuppressedReason string `json:"SuppressedReason,omitempty"`
}

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

var (
	workDir          = flag.String("work-dir", "tmp", "Working directory")
	localData        = flag.String("local-data", "", "Path to local all.zip or directory containing OSV data")
	linterBinary     = flag.String("linter-bin", "osv-linter", "Path to osv-linter binary")
	suppressionsFile = flag.String("suppressions-file", "", "Optional path to custom linter suppressions YAML (defaults to embedded rules)")
	dryRun           = flag.Bool("dry-run", true, "Dry run mode (no GCS upload or Datastore writes)")
	parallel         = flag.Int("parallel", runtime.GOMAXPROCS(0), "Number of parallel osv-linter workers")
	projectFlag      = flag.String("project", "", "GCP project ID (defaults to GOOGLE_CLOUD_PROJECT or \"oss-vdb-test\")")
	datastoreDBFlag  = flag.String("datastore-database", "", "Datastore database ID (defaults to DATASTORE_DATABASE_ID or \"\")")
	vulnBucketFlag   = flag.String("vuln-bucket", "", "GCS bucket containing all.zip (defaults to OSV_VULNERABILITIES_BUCKET or \"osv-test-vulnerabilities\")")
	linterBucketFlag = flag.String("linter-bucket", "", "GCS bucket for linter results (defaults to OSV_LINTER_BUCKET or \"osv-test-public-import-logs\")")
)

type workerConfig struct {
	gcpProject         string
	datastoreDB        string
	vulnBucket         string
	linterExportBucket string
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}

	return ""
}

func resolveConfig(projectOverride, datastoreDBOverride, vulnBucketOverride, linterBucketOverride string) workerConfig {
	return workerConfig{
		gcpProject:         firstNonEmpty(projectOverride, os.Getenv("GOOGLE_CLOUD_PROJECT"), os.Getenv("GCP_PROJECT"), defaultGCPProject),
		datastoreDB:        firstNonEmpty(datastoreDBOverride, os.Getenv("DATASTORE_DATABASE_ID")),
		vulnBucket:         firstNonEmpty(vulnBucketOverride, os.Getenv("OSV_VULNERABILITIES_BUCKET"), defaultVulnBucket),
		linterExportBucket: firstNonEmpty(linterBucketOverride, os.Getenv("OSV_LINTER_BUCKET"), defaultLinterExportBucket),
	}
}

func main() {
	logger.InitGlobalLogger()
	defer logger.Close()
	flag.Parse()
	if err := run(); err != nil {
		logger.Fatal("error running linter worker", slog.Any("err", err))
	}
}

func run() error {
	ctx := context.Background()
	cfg := resolveConfig(*projectFlag, *datastoreDBFlag, *vulnBucketFlag, *linterBucketFlag)
	logger.Info("Starting osv-linter-worker",
		slog.String("gcpProject", cfg.gcpProject),
		slog.String("datastoreDB", cfg.datastoreDB),
		slog.String("vulnBucket", cfg.vulnBucket),
		slog.String("linterExportBucket", cfg.linterExportBucket),
		slog.Bool("dryRun", *dryRun),
	)

	dsClient, err := datastore.NewClientWithDatabase(ctx, cfg.gcpProject, cfg.datastoreDB)
	if err != nil {
		return fmt.Errorf("failed to create datastore client: %w", err)
	}
	defer dsClient.Close()

	storageClient, err := storage.NewClient(ctx)
	if err != nil {
		return fmt.Errorf("failed to create storage client: %w", err)
	}
	defer storageClient.Close()

	sourceRepoStore := db.NewSourceRepositoryStore(dsClient)
	importFindingsStore := db.NewImportFindingsStore(dsClient, storageClient, cfg.linterExportBucket, linterResultDir)

	suppressions := linter.DefaultRegistry()
	if *suppressionsFile != "" {
		suppressions, err = linter.LoadFile(*suppressionsFile)
		if err != nil {
			return fmt.Errorf("failed to load suppressions: %w", err)
		}
	}

	prefixToSource, err := constructPrefixToSourceMap(ctx, sourceRepoStore)
	if err != nil {
		return fmt.Errorf("failed to construct prefix map: %w", err)
	}

	tmpDir := filepath.Join(*workDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0755); err != nil {
		return fmt.Errorf("failed to create tmp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	dataDir, err := prepareData(ctx, storageClient, tmpDir, *localData, cfg.vulnBucket)
	if err != nil {
		return fmt.Errorf("failed to prepare data: %w", err)
	}

	linterResults, err := runLinter(*linterBinary, dataDir, *parallel)
	if err != nil {
		return fmt.Errorf("linter execution failed: %w", err)
	}

	if err := processLinterResult(ctx, importFindingsStore, linterResults, prefixToSource, suppressions, *dryRun); err != nil {
		return fmt.Errorf("failed to process linter result: %w", err)
	}

	return nil
}

func constructPrefixToSourceMap(ctx context.Context, store internalmodels.SourceRepositoryStore) (map[string]string, error) {
	prefixToSource := make(map[string]string)
	for source, err := range store.All(ctx) {
		if err != nil {
			return nil, err
		}
		for _, prefix := range source.IDPrefixes {
			prefixToSource[prefix] = source.Name
		}
	}

	return prefixToSource, nil
}

func prepareData(ctx context.Context, storageClient *storage.Client, tmpDir, localData, vulnBucket string) (string, error) {
	if localData != "" {
		info, err := os.Stat(localData)
		if err != nil {
			return "", fmt.Errorf("failed to stat local data: %w", err)
		}
		if info.IsDir() {
			hasJSON := false
			err := filepath.WalkDir(localData, func(_ string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() && filepath.Ext(d.Name()) == ".json" {
					hasJSON = true
					return filepath.SkipAll
				}

				return nil
			})
			if err != nil {
				return "", fmt.Errorf("failed to walk data dir: %w", err)
			}
			if !hasJSON {
				if _, err := os.Stat(filepath.Join(localData, zipFilePath)); err == nil {
					logger.Warn("Directory contains no JSON files but contains all.zip. Did you forget to unzip it?", slog.String("dir", localData))
				}
			}

			return localData, nil
		}
		// Assume zip file
		logger.Info("Unzipping local file", slog.String("localData", localData), slog.String("tmpDir", tmpDir))
		if err := unzip(ctx, localData, tmpDir); err != nil {
			return "", err
		}

		return tmpDir, nil
	}

	// Download from GCS
	logger.Info("Downloading file", slog.String("zipFilePath", zipFilePath), slog.String("vulnBucket", vulnBucket))
	bucket := storageClient.Bucket(vulnBucket)
	rc, err := bucket.Object(zipFilePath).NewReader(ctx)
	if err != nil {
		return "", err
	}
	defer rc.Close()

	zipDest := filepath.Join(tmpDir, zipFilePath)
	outFile, err := os.Create(zipDest)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(outFile, rc); err != nil {
		outFile.Close()
		return "", err
	}
	if err := outFile.Close(); err != nil {
		return "", err
	}

	logger.Info("Unzipping file", slog.String("zipDest", zipDest), slog.String("tmpDir", tmpDir))
	if err := unzip(ctx, zipDest, tmpDir); err != nil {
		return "", err
	}
	if err := os.Remove(zipDest); err != nil {
		logger.Warn("Failed to remove temporary zip file", slog.String("zipDest", zipDest), slog.Any("err", err))
	}

	return tmpDir, nil
}

func safeJoin(base, name string) (string, error) {
	if name == "" || filepath.IsAbs(name) {
		return "", fmt.Errorf("path %s is not a subpath of %s", name, base)
	}
	newFilePath := filepath.Join(base, name)

	if rel, err := filepath.Rel(base, newFilePath); err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("path %s is not a subpath of %s", name, base)
	}

	return newFilePath, nil
}

type zipEntry struct {
	file *zip.File
	path string
}

func unzip(ctx context.Context, src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()

	dest, err = filepath.Abs(dest)
	if err != nil {
		return err
	}
	cleanedDest := filepath.Clean(dest)

	dirs := make(map[string]struct{})
	files := make([]zipEntry, 0, len(r.File))
	for _, f := range r.File {
		fpath, err := safeJoin(cleanedDest, f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			dirs[fpath] = struct{}{}
			continue
		}
		dirs[filepath.Dir(fpath)] = struct{}{}
		files = append(files, zipEntry{file: f, path: fpath})
	}

	for dir := range dirs {
		if err := os.MkdirAll(dir, os.ModePerm); err != nil {
			return err
		}
	}

	if len(files) == 0 {
		return nil
	}

	workers := min(len(files), runtime.GOMAXPROCS(0)*2, 16)
	var next atomic.Int64
	g, gCtx := errgroup.WithContext(ctx)
	for range workers {
		g.Go(func() error {
			for {
				if gCtx.Err() != nil {
					return gCtx.Err()
				}
				i := int(next.Add(1) - 1)
				if i >= len(files) {
					return nil
				}
				if err := extractZipFile(files[i].file, files[i].path); err != nil {
					return err
				}
			}
		})
	}

	return g.Wait()
}

func extractZipFile(f *zip.File, fpath string) (err error) {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	outFile, err := os.OpenFile(fpath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := outFile.Close(); err == nil {
			err = closeErr
		}
	}()

	// Limit file size to 1GB to prevent decompression bombs (G110)
	// OSV JSON files should be much smaller than this.
	const maxFileSize = 1024 * 1024 * 1024 // 1GB
	_, err = io.Copy(outFile, io.LimitReader(rc, maxFileSize))

	return err
}

func decodeLinterOutput(r io.Reader) (map[string][]linterFinding, error) {
	var results map[string][]linterFinding
	if err := json.NewDecoder(r).Decode(&results); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("linter output is empty")
		}

		return nil, fmt.Errorf("failed to parse linter output: %w", err)
	}

	return results, nil
}

func runLinter(binaryPath, dataDir string, parallel int) (map[string][]linterFinding, error) {
	// If binaryPath has no path separators, check if it exists in CWD.
	// exec.Command only looks in PATH for names without separators.
	if !strings.Contains(binaryPath, string(os.PathSeparator)) {
		if _, err := os.Stat(binaryPath); err == nil {
			binaryPath = "./" + binaryPath
		}
	}

	//nolint:gosec // G204: binaryPath and dataDir are trusted worker flags/directories.
	cmd := exec.Command(binaryPath, "record", "check", "--json", "--parallel", strconv.Itoa(max(parallel, 1)), "--collection", "offline", dataDir)
	logger.Info("Executing linter", slog.String("cmd", cmd.String()))

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		logger.Error("Linter execution failed unexpectedly", slog.Any("err", err))
		return nil, err
	}

	results, decodeErr := decodeLinterOutput(stdout)
	// Drain any remaining stdout before Wait so the child cannot block on a full pipe.
	_, _ = io.Copy(io.Discard, stdout)

	waitErr := cmd.Wait()
	if waitErr != nil {
		if _, ok := errors.AsType[*exec.ExitError](waitErr); !ok {
			logger.Error("Linter execution failed unexpectedly", slog.Any("err", waitErr), slog.String("stderr", strings.TrimSpace(stderr.String())))
			return nil, waitErr
		}
	}

	if decodeErr != nil {
		if stderrMsg := strings.TrimSpace(stderr.String()); stderrMsg != "" {
			logger.Error("Linter failed to produce valid output", slog.Any("err", decodeErr), slog.Any("waitErr", waitErr), slog.String("stderr", stderrMsg))
		}

		return nil, decodeErr
	}

	logger.Info("Successfully parsed linter output", slog.Int("files", len(results)))

	return results, nil
}

type prefixSourcePair struct {
	prefix string
	source string
}

func sortPrefixesLongestFirst(prefixToSource map[string]string) []prefixSourcePair {
	pairs := make([]prefixSourcePair, 0, len(prefixToSource))
	for p, src := range prefixToSource {
		pairs = append(pairs, prefixSourcePair{prefix: p, source: src})
	}
	slices.SortFunc(pairs, func(a, b prefixSourcePair) int {
		return cmp.Or(
			cmp.Compare(len(b.prefix), len(a.prefix)),
			cmp.Compare(a.prefix, b.prefix),
		)
	})

	return pairs
}

func resolveSource(bugID string, sortedPrefixes []prefixSourcePair) string {
	for _, pair := range sortedPrefixes {
		if strings.HasPrefix(bugID, pair.prefix) {
			return pair.source
		}
	}

	return ""
}

func processLinterResult(
	ctx context.Context,
	store internalmodels.ImportFindingsStore,
	results map[string][]linterFinding,
	prefixToSource map[string]string,
	suppressions *linter.Registry,
	dryRun bool,
) error {
	// 1. Annotate suppressed findings in-place for GCS upload and build active Datastore findings
	// before launching concurrent GCS upload / Datastore batch workers.
	sortedPrefixes := sortPrefixesLongestFirst(prefixToSource)
	linterBugs := make(map[string]bool)
	findingsToPut := make([]*internalmodels.ImportFinding, 0, len(results))
	now := time.Now().UTC()
	var suppressedFindingsCount, suppressedRecordsCount int

	for filename, findingsList := range results {
		if len(findingsList) == 0 {
			continue
		}

		bugID := strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename))
		source := resolveSource(bugID, sortedPrefixes)

		uniqueFindings := make(map[internalmodels.ImportFindings]bool)
		for i := range findingsList {
			f := &findingsList[i]
			code := cmp.Or(f.Code, "UNKNOWN_CODE")

			if reason, suppressed := suppressions.Match(source, bugID, code, f.Message); suppressed {
				f.Suppressed = true
				f.SuppressedReason = reason
				suppressedFindingsCount++

				continue
			}

			importFinding := errorCodeMapping[code]
			if importFinding == 0 {
				importFinding = internalmodels.ImportFindingsNone
			}
			uniqueFindings[importFinding] = true
		}

		if len(uniqueFindings) == 0 {
			suppressedRecordsCount++
			continue
		}

		linterBugs[bugID] = true

		sortedFindings := make([]internalmodels.ImportFindings, 0, len(uniqueFindings))
		for f := range uniqueFindings {
			sortedFindings = append(sortedFindings, f)
		}
		slices.Sort(sortedFindings)

		finding := &internalmodels.ImportFinding{
			BugID:       bugID,
			Source:      source,
			Findings:    sortedFindings,
			LastAttempt: now,
		}
		findingsToPut = append(findingsToPut, finding)
	}

	if suppressedFindingsCount > 0 {
		logger.Info("Applied linter suppressions",
			slog.Int("suppressed_findings", suppressedFindingsCount),
			slog.Int("fully_suppressed_records", suppressedRecordsCount))
	}

	g, groupCtx := errgroup.WithContext(ctx)

	g.Go(func() error {
		if err := uploadRecordToStore(groupCtx, store, results, sortedPrefixes, dryRun); err != nil {
			logger.Error("Failed to upload results to store", slog.Any("err", err))
			return nil
		}

		return nil
	})

	// 2. Fetch existing findings (Async)
	existingIDs := make(map[string]bool)
	g.Go(func() error {
		ids, err := store.ListIDs(groupCtx)
		if err != nil {
			return fmt.Errorf("failed to fetch existing findings: %w", err)
		}
		for _, id := range ids {
			existingIDs[id] = true
		}

		return nil
	})

	// Launch workers to process findingsToPut

	// Create a channel for batches
	batchChan := make(chan []*internalmodels.ImportFinding, len(findingsToPut)/batchSize+1)

	// Fill channel
	for i := 0; i < len(findingsToPut); i += batchSize {
		end := min(i+batchSize, len(findingsToPut))
		batchChan <- findingsToPut[i:end]
	}
	close(batchChan)

	// Start workers
	var updatedCount int64
	for range maxConcurrency {
		g.Go(func() error {
			for batch := range batchChan {
				if err := processBatch(groupCtx, store, batch, now, &updatedCount, dryRun); err != nil {
					return err
				}
			}

			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return err
	}

	logger.Info("Updated/Created findings", slog.Int64("count", updatedCount))

	var idsToDelete []string
	for id := range existingIDs {
		if !linterBugs[id] {
			idsToDelete = append(idsToDelete, id)
			logger.Debug("Deleting stale finding", slog.String("bugID", id))
		}
	}

	if len(idsToDelete) > 0 {
		if dryRun {
			logger.Info("Dry run: skipping deletion of stale findings", slog.Int("count", len(idsToDelete)))
		} else {
			// Delete in batches
			deleteG, deleteCtx := errgroup.WithContext(ctx)
			deleteBatchChan := make(chan []string, len(idsToDelete)/batchSize+1)

			for i := 0; i < len(idsToDelete); i += batchSize {
				end := min(i+batchSize, len(idsToDelete))
				deleteBatchChan <- idsToDelete[i:end]
			}
			close(deleteBatchChan)

			for range maxConcurrency {
				deleteG.Go(func() error {
					for batch := range deleteBatchChan {
						if err := store.DeleteMulti(deleteCtx, batch); err != nil {
							return err
						}
					}

					return nil
				})
			}
			if err := deleteG.Wait(); err != nil {
				return fmt.Errorf("failed to delete stale findings: %w", err)
			}
		}
	}

	return nil
}

func processBatch(ctx context.Context, store internalmodels.ImportFindingsStore, batch []*internalmodels.ImportFinding, now time.Time, updatedCount *int64, dryRun bool) error {
	bugIDs := make([]string, len(batch))
	for j, f := range batch {
		bugIDs[j] = f.BugID
	}

	existing, err := store.GetMulti(ctx, bugIDs)
	if err != nil {
		return err
	}

	for j, f := range batch {
		if f == nil {
			continue
		}
		if existing[j] == nil {
			batch[j].FirstSeen = now
			logger.Info("New finding", slog.String("bugID", batch[j].BugID))
		} else {
			batch[j].FirstSeen = existing[j].FirstSeen
			if batch[j].Source == existing[j].Source && equalFindings(batch[j].Findings, existing[j].Findings) {
				batch[j] = nil // Skip
			}
		}
	}

	var cleanBatch []*internalmodels.ImportFinding
	for _, f := range batch {
		if f != nil {
			cleanBatch = append(cleanBatch, f)
		}
	}

	if len(cleanBatch) > 0 {
		if dryRun {
			logger.Info("Dry run: skipping put of findings", slog.Int("count", len(cleanBatch)))
		} else {
			if err := store.PutMulti(ctx, cleanBatch); err != nil {
				return err
			}
		}
		atomic.AddInt64(updatedCount, int64(len(cleanBatch)))
	}

	return nil
}

func equalFindings(a, b []internalmodels.ImportFindings) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

func uploadRecordToStore(ctx context.Context, store internalmodels.ImportFindingsStore, results map[string][]linterFinding, sortedPrefixes []prefixSourcePair, dryRun bool) error {
	existingObjects, err := store.ListResultSources(ctx)
	if err != nil {
		return err
	}

	sourceResults := make(map[string]map[string][]linterFinding)
	for filename, findings := range results {
		bugID := strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename))
		source := resolveSource(bugID, sortedPrefixes)
		if source == "" {
			continue
		}
		if _, ok := sourceResults[source]; !ok {
			sourceResults[source] = make(map[string][]linterFinding)
		}
		sourceResults[source][filename] = findings
	}

	// Parallel upload with lazy marshaling and CRC32C skip for unchanged objects.
	gUpload, uploadCtx := errgroup.WithContext(ctx)
	uploadChan := make(chan string, len(sourceResults))

	for source, res := range sourceResults {
		if len(res) == 0 {
			continue
		}
		uploadChan <- source
	}
	close(uploadChan)

	for range maxConcurrency {
		gUpload.Go(func() error {
			for source := range uploadChan {
				if uploadCtx.Err() != nil {
					return uploadCtx.Err()
				}

				data, err := json.MarshalIndent(sourceResults[source], "", "  ")
				if err != nil {
					return err
				}

				targetPath := filepath.Join(linterResultDir, source, "result.json")
				if existingCRC, ok := existingObjects[targetPath]; ok && existingCRC != 0 && existingCRC == crc32.Checksum(data, castagnoliTable) {
					logger.Info("Skipping unchanged results", slog.String("source", source))
					continue
				}

				if dryRun {
					logger.Info("Dry run: skipping upload", slog.String("source", source))
					continue
				}

				if err := store.UploadResult(uploadCtx, source, data); err != nil {
					return err
				}
				logger.Info("Uploaded results for "+source, slog.String("source", source))
			}

			return nil
		})
	}

	if err := gUpload.Wait(); err != nil {
		return err
	}

	// Calculate what to delete
	var toDelete []string
	for objName := range existingObjects {
		relPath, err := filepath.Rel(linterResultDir, objName)
		if err != nil {
			continue
		}
		parts := strings.Split(relPath, string(filepath.Separator))
		if len(parts) < 2 {
			continue
		}
		source := parts[0]
		if _, ok := sourceResults[source]; !ok {
			toDelete = append(toDelete, objName)
			logger.Info("Found stale object", slog.String("name", objName), slog.String("source", source))
		}
	}

	if len(toDelete) == 0 {
		return nil
	}

	if dryRun {
		logger.Info("Dry run: skipping deletion of objects", slog.Int("count", len(toDelete)))
		return nil
	}

	// Parallel delete
	gDelete, deleteCtx := errgroup.WithContext(ctx)
	deleteChan := make(chan string, len(toDelete))
	for _, name := range toDelete {
		deleteChan <- name
	}
	close(deleteChan)

	for range maxConcurrency {
		gDelete.Go(func() error {
			for name := range deleteChan {
				if err := store.DeleteResult(deleteCtx, name); err != nil {
					logger.Error("Failed to delete object", slog.String("name", name), slog.Any("err", err))
				} else {
					logger.Info("Deleted old result", slog.String("name", name))
				}
			}

			return nil
		})
	}

	return gDelete.Wait()
}
