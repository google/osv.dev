package worker

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strings"

	"cloud.google.com/go/pubsub/v2"
	"github.com/google/osv.dev/go/internal/gitter"
	"github.com/google/osv.dev/go/internal/metrics"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/internal/osvutil/schema"
	"github.com/google/osv.dev/go/internal/worker/pipeline"
	"github.com/google/osv.dev/go/logger"
	"github.com/google/osv.dev/go/osv/ecosystem"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Engine struct {
	Stores   Stores
	Pipeline []pipeline.Enricher

	GitterHost        string
	GitterClient      *http.Client
	NotifyPyPI        bool
	EcosystemProvider *ecosystem.Provider
}

func (e *Engine) RunTask(ctx context.Context, task Task) error {
	switch task.Type {
	case TaskDelete:
		return e.handleDelete(ctx, task)
	case TaskUpdate:
		return e.handleUpdate(ctx, task)
	default:
		return fmt.Errorf("unknown task type: %v", task.Type)
	}
}

func (e *Engine) handleUpdate(ctx context.Context, task Task) error {
	var gitterClient gitter.Client
	if e.GitterHost != "" {
		var err error
		gitterClient, err = gitter.NewClient(e.GitterHost, e.GitterClient)
		if err != nil {
			logger.WarnContext(ctx, "Failed to create gitter client", slog.Any("error", err))
		}
	}

	params := pipeline.EnrichParams{
		PathInSource:      task.PathInSource,
		EcosystemProvider: e.EcosystemProvider,
		RelationsStore:    e.Stores.Relations,
		GitterClient:      gitterClient,
	}
	var err error
	params.SourceRepo, err = e.Stores.SourceRepo.Get(ctx, task.SourceID)
	if err != nil {
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorSourceRepo, true)
		return err
	}
	if task.Vuln == nil {
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorParse, false)
		return fmt.Errorf("%w: vuln not provided", models.ErrInvalidArgument)
	}
	vulnID := task.Vuln.GetId()
	if !schema.IsValidID(vulnID) {
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorParse, false)
		return fmt.Errorf("%w: invalid vulnerability ID %q", models.ErrInvalidArgument, vulnID)
	}
	if !schema.HasValidPrefix(vulnID, params.SourceRepo.IDPrefixes) {
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorParse, false)
		return fmt.Errorf("%w: vulnerability ID %q does not match allowed prefixes %v for source %q",
			models.ErrInvalidArgument, vulnID, params.SourceRepo.IDPrefixes, task.SourceID)
	}

	// Get the current state of the vuln to check against
	current, err := e.Stores.Vulnerability.GetFull(ctx, task.Vuln.GetId())
	if err == nil {
		params.ExistingVuln = current
	} else if !errors.Is(err, models.ErrNotFound) {
		logger.ErrorContext(ctx, "Failed to get current vuln state", slog.String("vuln_id", task.Vuln.GetId()), slog.Any("error", err))
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorDatastoreGet, true)

		return fmt.Errorf("failed to get current vuln state: %w", err)
	}

	enriched := proto.Clone(task.Vuln).(*osvschema.Vulnerability)
	for _, enricher := range e.Pipeline {
		if err := enricher.Enrich(ctx, enriched, &params); err != nil {
			logger.ErrorContext(ctx, "Enricher failed with error",
				slog.String("id", enriched.GetId()),
				slog.String("enricher", fmt.Sprintf("%T", enricher)),
				slog.Any("error", err),
			)
			metrics.RecordWorkerFailedTask(metrics.WorkerErrorEnrich, true)

			return err
		}
	}

	commits, err := e.populateAffectedCommitsAndTags(ctx, enriched, params.SourceRepo)
	if err != nil {
		logger.ErrorContext(ctx, "Populate affected commits failed", slog.String("id", enriched.GetId()), slog.Any("error", err))
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorCommitEnum, true)

		return err
	}

	if params.ExistingVuln == nil || e.isSemanticallyDifferent(current, enriched) {
		enriched.Modified = timestamppb.Now()
	} else if current.GetModified().AsTime().After(enriched.GetModified().AsTime()) {
		enriched.Modified = current.GetModified()
	}

	// Ensure Modified is at least as new as Withdrawn
	if enriched.GetWithdrawn() != nil && enriched.GetWithdrawn().AsTime().After(enriched.GetModified().AsTime()) {
		enriched.Modified = enriched.GetWithdrawn()
	}

	var rawSHA256 []byte
	if task.SHA256 != "" {
		if decoded, err := hex.DecodeString(task.SHA256); err == nil {
			rawSHA256 = decoded
		}
	}

	if err := e.Stores.Vulnerability.Write(ctx, models.WriteRequest{
		ID:              enriched.GetId(),
		Source:          task.SourceID,
		Path:            task.PathInSource,
		Raw:             task.Vuln,
		RawJSON:         task.RawJSON,
		RawSHA256:       rawSHA256,
		FetchedAt:       task.ReceivedTime,
		GitCommitHash:   task.GitCommitHash,
		GCSGeneration:   task.GCSGeneration,
		Enriched:        enriched,
		AffectedCommits: commits,
	}); err != nil {
		retryable := !errors.Is(err, models.ErrSourceMismatch) && !errors.Is(err, models.ErrInvalidArgument)
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorWrite, retryable)

		return err
	}

	if e.NotifyPyPI {
		e.notifyPyPI(ctx, enriched, current)
	}

	// Remove ImportFindings
	if e.Stores.ImportFindings != nil {
		if err := e.Stores.ImportFindings.Clear(ctx, enriched.GetId()); err != nil {
			// Don't really want to return an error here since we successfully wrote the vuln
			logger.ErrorContext(ctx, "Failed to clear import findings", slog.String("vuln_id", enriched.GetId()), slog.Any("error", err))
		}
	}

	return nil
}

// semanticallyIgnoredFields are the top-level Vulnerability fields that are not
// considered when deciding whether a vulnerability has changed.
var semanticallyIgnoredFields = []protoreflect.Name{"modified", "published", "schema_version"}

// isSemanticallyDifferent reports whether the two vulnerabilities differ in any
// field other than semanticallyIgnoredFields.
//
// This intentionally uses proto.Equal rather than go-cmp with protocmp.Transform:
// protocmp converts every message into nested maps, which for large records
// (e.g. Ubuntu kernel USNs with big database_specific Structs) allocated
// gigabytes and took tens of seconds per comparison, causing worker OOMs.
func (e *Engine) isSemanticallyDifferent(vuln1, vuln2 *osvschema.Vulnerability) bool {
	return !proto.Equal(withoutSemanticallyIgnoredFields(vuln1), withoutSemanticallyIgnoredFields(vuln2))
}

// withoutSemanticallyIgnoredFields returns a shallow copy of vuln with the
// semanticallyIgnoredFields cleared. Nested messages and lists are shared with
// vuln rather than copied, so the result must only be read, never modified.
func withoutSemanticallyIgnoredFields(vuln *osvschema.Vulnerability) *osvschema.Vulnerability {
	if vuln == nil {
		return nil
	}
	src := vuln.ProtoReflect()
	dst := (&osvschema.Vulnerability{}).ProtoReflect()
	src.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if !slices.Contains(semanticallyIgnoredFields, fd.Name()) {
			dst.Set(fd, v)
		}

		return true
	})
	dst.SetUnknown(src.GetUnknown())

	return dst.Interface().(*osvschema.Vulnerability)
}

func (e *Engine) handleDelete(ctx context.Context, task Task) error {
	id := idFromPath(task.PathInSource)
	if !schema.IsValidID(id) {
		logger.WarnContext(ctx, "Skipping deletion: invalid vulnerability ID derived from path",
			slog.String("id", id),
			slog.String("path", task.PathInSource),
			slog.String("source", task.SourceID))
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorDelete, false)

		return fmt.Errorf("%w: invalid vulnerability ID %q from path %q", models.ErrInvalidArgument, id, task.PathInSource)
	}

	// Fetch the 'Last Known Good' state from the DB
	existing, ref, err := e.Stores.Vulnerability.GetWithMetadata(ctx, id)
	if errors.Is(err, models.ErrNotFound) {
		logger.WarnContext(ctx, "Requested deletion for non-existent record",
			slog.String("id", id),
			slog.String("path", task.PathInSource),
			slog.String("source", task.SourceID))

		return nil // Nothing to do
	}
	if err != nil {
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorDelete, true)
		return err
	}

	// Safety Check: Does the record in the DB still belong to this source and path?
	if ref.Source != task.SourceID || ref.Path != task.PathInSource {
		logger.WarnContext(ctx, "Skipping deletion: record source or path mismatch",
			slog.String("id", id),
			slog.String("current_source", ref.Source),
			slog.String("requested_source", task.SourceID),
			slog.String("current_path", ref.Path),
			slog.String("requested_path", task.PathInSource))

		return nil
	}

	// Already withdrawn?
	if existing.GetWithdrawn() != nil {
		logger.InfoContext(ctx, "Vulnerability already withdrawn, skipping deletion", slog.String("id", id))

		return nil
	}

	// Set the withdrawn + modified dates
	withdrawn := proto.Clone(existing).(*osvschema.Vulnerability)
	withdrawn.Withdrawn = timestamppb.Now()
	withdrawn.Modified = timestamppb.Now()

	// Save the new "Withdrawn" state
	if err := e.Stores.Vulnerability.Write(ctx, models.WriteRequest{
		ID:       id,
		Source:   task.SourceID,
		Path:     task.PathInSource,
		Enriched: withdrawn,
		// When deleting, we clear the commit index
		AffectedCommits: models.AffectedCommitsResult{Skip: false, Commits: nil},
	}); err != nil {
		retryable := !errors.Is(err, models.ErrSourceMismatch) && !errors.Is(err, models.ErrInvalidArgument)
		metrics.RecordWorkerFailedTask(metrics.WorkerErrorDelete, retryable)

		return err
	}

	// Notify PyPI
	if e.NotifyPyPI {
		e.notifyPyPI(ctx, withdrawn, existing)
	}

	return nil
}

// notifyPyPI publishes a message to a Pub/Sub topic.
// Note that this does not directly notify PyPI; a Cloud Run function
// consumes from this topic to handle the actual notification.
func (e *Engine) notifyPyPI(ctx context.Context, vuln, old *osvschema.Vulnerability) {
	if e.Stores.PyPIPublisher == nil || !schema.IsValidID(vuln.GetId()) {
		return
	}

	newHasPyPI := false
	for _, affected := range vuln.GetAffected() {
		if affected.GetPackage().GetEcosystem() == "PyPI" {
			newHasPyPI = true
			break
		}
	}

	oldHasPyPI := false
	if old != nil {
		for _, affected := range old.GetAffected() {
			if affected.GetPackage().GetEcosystem() == "PyPI" {
				oldHasPyPI = true
				break
			}
		}
	}

	// If neither has PyPI, nothing to do.
	if !newHasPyPI && !oldHasPyPI {
		return
	}

	toNotify := vuln
	// If it was removed from PyPI, we need to notify with a withdrawn date to trigger a deletion in the bridge.
	if oldHasPyPI && !newHasPyPI {
		toNotify = proto.Clone(vuln).(*osvschema.Vulnerability)
		toNotify.Withdrawn = timestamppb.Now()
		// Copy over the PyPI affected ranges from the old vuln so the bridge knows which project to withdraw.
		for _, affected := range old.GetAffected() {
			if affected.GetPackage().GetEcosystem() == "PyPI" {
				toNotify.Affected = append(toNotify.Affected, proto.Clone(affected).(*osvschema.Affected))
			}
		}
	}

	data, err := protojson.Marshal(toNotify)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to marshal vuln for PyPI notification", slog.String("id", vuln.GetId()), slog.Any("error", err))
		return
	}

	res := e.Stores.PyPIPublisher.Publish(ctx, &pubsub.Message{
		Data: data,
	})

	_, err = res.Get(ctx)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to publish PyPI notification", slog.String("id", vuln.GetId()), slog.Any("error", err))
	} else {
		logger.InfoContext(ctx, "Published PyPI notification", slog.String("id", vuln.GetId()))
	}
}

func idFromPath(p string) string {
	return strings.TrimSuffix(path.Base(p), path.Ext(p))
}
