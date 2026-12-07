// Package writer handles allocating workers to intelligently uploading OSV records to a bucket
package writer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cloud.google.com/go/storage"
	"golang.org/x/sync/errgroup"
	"google.golang.org/api/googleapi"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/google/osv.dev/vulnfeeds/gcs-tools"
	"github.com/google/osv.dev/vulnfeeds/models"
	"github.com/google/osv.dev/vulnfeeds/utility/logger"
	"github.com/google/osv.dev/vulnfeeds/vulns"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

const (
	// hashMetadataKey is the key for the sha256 hash in the GCS object metadata.
	hashMetadataKey   = "sha256-hash"
	overrideFolder    = "osv-output-overrides" // location of overrides within bucket
	parallelStartYear = 2018
)

// ErrUploadSkipped indicates that an upload was intentionally skipped because
// the vulnerability payload is unchanged.
var ErrUploadSkipped = errors.New("upload skipped")

var validVulnIDRegex = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidateVulnID checks that a vulnerability ID is safe to use as a single
// filename or GCS object path component.
func ValidateVulnID(id string) error {
	if id == "" || id == "." || id == ".." || !validVulnIDRegex.MatchString(id) {
		return fmt.Errorf("invalid vulnerability ID %q", id)
	}

	return nil
}

// safeGCSObjectName constructs a GCS object name from prefix, id, and suffix,
// ensuring id is a valid single path component and stays within prefix.
func safeGCSObjectName(prefix, id, suffix string) (string, error) {
	if err := ValidateVulnID(id); err != nil {
		return "", err
	}
	cleanPrefix := strings.Trim(path.Clean(prefix), "/")
	if prefix == "" || cleanPrefix == "" || cleanPrefix == "." {
		return id + suffix, nil
	}
	objName := path.Join(cleanPrefix, id+suffix)
	if !strings.HasPrefix(objName, cleanPrefix+"/") {
		return "", fmt.Errorf("GCS object name %q escapes prefix %q", objName, cleanPrefix)
	}

	return objName, nil
}

// SafeLocalFilePath constructs a local filesystem path from baseDir, id, and suffix,
// ensuring id is a valid single path component and stays within baseDir.
func SafeLocalFilePath(baseDir, id, suffix string) (string, error) {
	if err := ValidateVulnID(id); err != nil {
		return "", err
	}
	cleanBase := filepath.Clean(baseDir)
	targetPath := filepath.Join(cleanBase, id+suffix)
	rel, err := filepath.Rel(cleanBase, targetPath)
	if err != nil || !filepath.IsLocal(rel) || strings.ContainsRune(rel, filepath.Separator) {
		return "", fmt.Errorf("path %q escapes base directory %q", targetPath, baseDir)
	}

	return targetPath, nil
}

// writeToDisk writes the vulnerability to a local file.
// It returns an error if the file could not be written.
// Writes out withdrawn records regardless of whether they don't already exist.
func writeToDisk(v *osvschema.Vulnerability, preModifiedBuf []byte, outputPrefix string) error {
	filePath, err := SafeLocalFilePath(outputPrefix, v.GetId(), ".json")
	if err != nil {
		return fmt.Errorf("failed to construct OSV file path: %w", err)
	}
	err = os.WriteFile(filePath, preModifiedBuf, 0600)
	if err != nil {
		return fmt.Errorf("failed to write OSV file at %s: %w", filePath, err)
	}

	return nil
}

// prepareVulnUpload marshals a vulnerability record, calculates its SHA256 hash (excluding the Modified time), updates its Modified time, and returns the hash and the updated payload.
func prepareVulnUpload(vuln *osvschema.Vulnerability) (hexHash string, postModifiedBuf []byte, err error) {
	if vuln == nil || vuln.GetId() == "" {
		return "", nil, errors.New("invalid vulnerability provided")
	}

	var buf bytes.Buffer
	v := vulns.Vulnerability{Vulnerability: vuln}
	if err := v.ToJSON(&buf); err != nil {
		return "", nil, fmt.Errorf("failed to marshal vulnerability %s: %w", vuln.GetId(), err)
	}
	preModifiedBuf := buf.Bytes()
	hash := sha256.Sum256(preModifiedBuf)
	hexHash = hex.EncodeToString(hash[:])

	vuln.Modified = timestamppb.New(time.Now().UTC())
	var postBuf bytes.Buffer
	vPost := vulns.Vulnerability{Vulnerability: vuln}
	if err := vPost.ToJSON(&postBuf); err != nil {
		return "", nil, fmt.Errorf("failed to marshal vulnerability with modified time for %s: %w", vuln.GetId(), err)
	}

	return hexHash, postBuf.Bytes(), nil
}

// uploadIfChanged uploads the vulnerability to a GCS bucket if it has changed.
// It returns an error if the upload failed, or ErrUploadSkipped if the upload
// was intentionally avoided (e.g. because the GCS object has a matching hash).
func uploadIfChanged(ctx context.Context, v *osvschema.Vulnerability, hexHash string, postModifiedBuf []byte, outBkt *storage.BucketHandle, outputPrefix string) error {
	vulnID := v.GetId()
	objName, err := safeGCSObjectName(outputPrefix, vulnID, ".json")
	if err != nil {
		return fmt.Errorf("failed to construct GCS object name: %w", err)
	}
	obj := outBkt.Object(objName)

	// Check if object exists and if hash matches.
	attrs, err := obj.Attrs(ctx)
	if err == nil {
		// Object exists, check hash.
		if attrs.Metadata != nil && attrs.Metadata[hashMetadataKey] == hexHash {
			return ErrUploadSkipped
		}
	} else if !errors.Is(err, storage.ErrObjectNotExist) {
		return fmt.Errorf("failed to get object attributes for %s: %w", vulnID, err)
	}

	// Object does not exist or hash differs, upload.
	logger.Info("Uploading vulnerability record to GCS", slog.String("id", vulnID), slog.String("object", objName))

	wc := obj.NewWriter(ctx)
	wc.ChunkSize = googleapi.MinUploadChunkSize
	wc.Metadata = map[string]string{
		hashMetadataKey: hexHash,
	}
	wc.ContentType = "application/json"

	if _, err := wc.Write(postModifiedBuf); err != nil {
		// Try to close writer even if write failed.
		if closeErr := wc.Close(); closeErr != nil {
			logger.Error("failed to close GCS writer after write error", slog.String("id", vulnID), slog.Any("err", closeErr))
		}

		return fmt.Errorf("failed to write to GCS object for %s: %w", vulnID, err)
	}

	if err := wc.Close(); err != nil {
		return fmt.Errorf("failed to close GCS writer for %s: %w", vulnID, err)
	}

	return nil
}

// handleOverride checks for and applies a vulnerability override if it exists.
// It returns the vulnerability to process, a pre-marshalled buffer if an override was used,
// and an error if a critical failure occurred.
func handleOverride(ctx context.Context, v *osvschema.Vulnerability, overridesBkt *storage.BucketHandle) (*osvschema.Vulnerability, []byte, error) {
	overrideObjName, err := safeGCSObjectName(overrideFolder, v.GetId(), ".json")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to construct override object name: %w", err)
	}
	overrideObj := overridesBkt.Object(overrideObjName)
	if _, err := overrideObj.Attrs(ctx); err != nil {
		if errors.Is(err, storage.ErrObjectNotExist) {
			// No override found.
			return v, nil, nil
		}
		// For any other error, we can't know if an override exists, so we return an error.
		logger.Error("failed to check for override object", slog.String("id", v.GetId()), slog.Any("err", err))

		return nil, nil, err
	}

	// Override exists, read it and replace original vulnerability.
	logger.Info("Using override", slog.String("id", v.GetId()))
	rc, err := overrideObj.NewReader(ctx)
	if err != nil {
		logger.Error("failed to get reader for override object", slog.String("id", v.GetId()), slog.Any("err", err))
		return nil, nil, err
	}
	defer rc.Close()

	overrideBuf, err := io.ReadAll(rc)
	if err != nil {
		logger.Error("failed to read override object", slog.String("id", v.GetId()), slog.Any("err", err))
		return nil, nil, err
	}

	var overrideV osvschema.Vulnerability
	if err := protojson.Unmarshal(overrideBuf, &overrideV); err != nil {
		logger.Error("failed to unmarshal override object", slog.String("id", v.GetId()), slog.Any("err", err))
		return nil, nil, err
	}

	return &overrideV, overrideBuf, nil
}

// VulnWorker is a generic worker that processes OSV vulnerabilities from a channel.
// It can upload them to a GCS bucket or write them to disk.
// It supports checking for overrides in a separate GCS bucket location if overridesBkt is not nil.
// For GCS uploads, it calculates a hash of the vulnerability (excluding the modified time) and compares it
// with the existing object's hash. The vulnerability is uploaded only if the hashes differ, with the
// modified time updated. This prevents updating the modified time for vulnerabilities with no content changes.
func VulnWorker(ctx context.Context, vulnChan <-chan *osvschema.Vulnerability, outBkt, overridesBkt *storage.BucketHandle, gcsHelper *gcs.Helper, outputPrefix string, counter *atomic.Uint64) {
	for v := range vulnChan {
		vulnID := v.GetId()
		if len(v.GetAffected()) == 0 && v.GetWithdrawn() == nil {
			logger.Warn("Skipping OSV record as no affected versions found.", slog.String("id", vulnID))
			continue
		}
		vulnToProcess := v
		var preModifiedBuf []byte
		var err error

		if overridesBkt != nil {
			vulnToProcess, preModifiedBuf, err = handleOverride(ctx, v, overridesBkt)
			if err != nil {
				logger.Error("Failed to use override", slog.Any("error", err))
				continue
			}
		}

		var writeErr error
		if outBkt == nil && gcsHelper == nil {
			// Write to local disk
			if preModifiedBuf == nil {
				// Marshal before setting modified time to generate hash.
				vuln := vulns.Vulnerability{Vulnerability: v}
				var buf bytes.Buffer
				if err := vuln.ToJSON(&buf); err != nil {
					logger.Error("failed to marshal vulnerability", slog.String("id", vulnID), slog.Any("err", err))
					continue
				}
				preModifiedBuf = buf.Bytes()
			}
			writeErr = writeToDisk(vulnToProcess, preModifiedBuf, outputPrefix)
		} else if gcsHelper != nil {
			// Upload to GCS asynchronously using pool
			writeErr = UploadVulnIfChangedAsync(gcsHelper, outputPrefix, vulnToProcess)
		} else {
			// Upload to GCS synchronously
			hexHash, postModifiedBuf, err := prepareVulnUpload(vulnToProcess)
			if err != nil {
				writeErr = err
			} else {
				writeErr = uploadIfChanged(ctx, vulnToProcess, hexHash, postModifiedBuf, outBkt, outputPrefix)
			}
		}

		if writeErr == nil {
			if outBkt == nil && gcsHelper == nil {
				logger.Info("Wrote to disk successfully", slog.String("id", vulnID))
			} else if gcsHelper != nil {
				logger.Info("Queued for upload successfully", slog.String("id", vulnID))
			} else {
				logger.Info("Uploaded to GCS successfully", slog.String("id", vulnID))
			}
			if counter != nil {
				counter.Add(1)
			}
		} else if errors.Is(writeErr, ErrUploadSkipped) {
			logger.Info("Skipping GCS upload, hash matches", slog.String("id", vulnID))
		} else {
			if outBkt == nil && gcsHelper == nil {
				logger.Error("Failed to write to disk", slog.String("id", vulnID), slog.Any("err", writeErr))
			} else if gcsHelper != nil {
				logger.Error("Failed to queue for upload", slog.String("id", vulnID), slog.Any("err", writeErr))
			} else {
				logger.Error("Failed to upload to GCS", slog.String("id", vulnID), slog.Any("err", writeErr))
			}
		}
	}
}

// UploadVulnsToGCS delegates workers to upload vulnerabilities to the buckets.
func UploadVulnsToGCS(
	ctx context.Context,
	jobName string,
	uploadToGCS bool,
	outputBucketName string,
	overridesBucketName string,
	numWorkers int,
	osvOutputPath string,
	vulnerabilities []*osvschema.Vulnerability,
	doDeletions bool,
) {
	var outBkt, overridesBkt *storage.BucketHandle
	var gcsHelper *gcs.Helper
	if uploadToGCS {
		storageClient, err := storage.NewClient(ctx)
		if err != nil {
			logger.Fatal("Failed to create storage client", slog.Any("err", err))
		}
		defer storageClient.Close()

		outBkt = storageClient.Bucket(outputBucketName)
		if overridesBucketName != "" {
			overridesBkt = storageClient.Bucket(overridesBucketName)
		}

		if doDeletions {
			validIDs := make([]string, len(vulnerabilities))
			for i, v := range vulnerabilities {
				validIDs[i] = v.GetId()
			}
			HandleDeletion(ctx, outBkt, osvOutputPath, validIDs)
		}

		gcsHelper, err = gcs.InitUploadPool(ctx, numWorkers, outputBucketName)
		if err != nil {
			logger.Fatal("Failed to initialize GCS upload pool", slog.Any("err", err))
		}
		defer gcsHelper.CloseAndWait()
	}
	var wg sync.WaitGroup
	var successCount atomic.Uint64
	vulnChan := make(chan *osvschema.Vulnerability, numWorkers)

	for range numWorkers {
		wg.Go(func() {
			VulnWorker(ctx, vulnChan, outBkt, overridesBkt, gcsHelper, osvOutputPath, &successCount)
		})
	}

	for _, v := range vulnerabilities {
		vulnChan <- v
	}

	close(vulnChan)
	wg.Wait()
	if gcsHelper != nil {
		gcsHelper.CloseAndWait()
	}
	logger.Info("Successfully processed "+jobName, slog.Int("count", len(vulnerabilities)))
	if outBkt == nil && gcsHelper == nil {
		logger.Info("Successfully wrote records to disk", slog.Uint64("count", successCount.Load()))
	}
}

func HandleDeletion(ctx context.Context, outBkt *storage.BucketHandle, osvOutputPath string, validVulnIDs []string) {
	// Check if any need to be deleted
	currentYear := time.Now().Year()
	var breakdowns []string
	for year := parallelStartYear; year <= currentYear; year++ {
		breakdowns = append(breakdowns, fmt.Sprintf("CVE-%d-", year))
	}
	bucketObjects, err := gcs.ListObjectsFast(ctx, outBkt, osvOutputPath, breakdowns)
	if err != nil {
		logger.Error("Failed to list bucket objects for deletion check, skipping deletion.", slog.Any("err", err))
		return
	}
	vulnFilenames := make(map[string]bool)
	for _, id := range validVulnIDs {
		filename := id + ".json"
		filePath := path.Join(osvOutputPath, filename)
		vulnFilenames[filePath] = true
	}
	for _, objName := range bucketObjects {
		if !vulnFilenames[objName] {
			logger.Info("Deleting stale object from bucket", slog.String("name", objName))
			obj := outBkt.Object(objName)
			if err := obj.Delete(ctx); err != nil {
				logger.Error("Failed to delete object", slog.String("name", objName), slog.Any("err", err))
			}
		}
	}
}

// HandleWithdrawnDeletions deletes objects in outBkt under osvOutputPath whose IDs are in withdrawnIDs,
// skipping any record that has a manual override in overridesBkt.
func HandleWithdrawnDeletions(ctx context.Context, outBkt, overridesBkt *storage.BucketHandle, osvOutputPath string, withdrawnIDs []string) {
	if outBkt == nil || len(withdrawnIDs) == 0 {
		return
	}

	currentYear := time.Now().Year()
	var breakdowns []string
	for year := parallelStartYear; year <= currentYear; year++ {
		breakdowns = append(breakdowns, fmt.Sprintf("CVE-%d-", year))
	}
	bucketObjects, err := gcs.ListObjectsFast(ctx, outBkt, osvOutputPath, breakdowns)
	if err != nil {
		logger.Error("Failed to list bucket objects for withdrawn deletion check, skipping deletion.", slog.Any("err", err))
		return
	}

	withdrawnPaths := make(map[string]string, len(withdrawnIDs))
	for _, id := range withdrawnIDs {
		objPath, err := safeGCSObjectName(osvOutputPath, id, ".json")
		if err != nil {
			logger.Warn("Skipping invalid withdrawn vulnerability ID", slog.String("id", id), slog.Any("err", err))
			continue
		}
		withdrawnPaths[objPath] = id
	}

	g, gCtx := errgroup.WithContext(ctx)
	g.SetLimit(32)

	for _, objName := range bucketObjects {
		vulnID, ok := withdrawnPaths[objName]
		if !ok {
			continue
		}

		g.Go(func() error {
			if overridesBkt != nil {
				overrideObjName, err := safeGCSObjectName(overrideFolder, vulnID, ".json")
				if err != nil {
					logger.Error("Invalid override object name for withdrawn deletion, skipping object", slog.String("name", objName), slog.Any("err", err))
					return nil
				}
				overrideObj := overridesBkt.Object(overrideObjName)
				_, err = overrideObj.Attrs(gCtx)
				if err == nil {
					logger.Info("Skipping withdrawn deletion due to override", slog.String("name", objName))
					return nil
				}
				if !errors.Is(err, storage.ErrObjectNotExist) {
					logger.Error("Failed to check override before withdrawn deletion, skipping object", slog.String("name", objName), slog.Any("err", err))
					return nil
				}
			}

			logger.Info("Deleting withdrawn CVE from bucket", slog.String("name", objName))
			if err := outBkt.Object(objName).Delete(gCtx); err != nil && !errors.Is(err, storage.ErrObjectNotExist) {
				logger.Error("Failed to delete withdrawn object", slog.String("name", objName), slog.Any("err", err))
			}

			return nil
		})
	}

	_ = g.Wait()
}

// DeleteLocalFiles removes files in osvOutputPath matching any ID in withdrawnIDs.
func DeleteLocalFiles(osvOutputPath string, withdrawnIDs []string) {
	for _, id := range withdrawnIDs {
		filePath, err := SafeLocalFilePath(osvOutputPath, id, ".json")
		if err != nil {
			logger.Error("Skipping invalid withdrawn vulnerability ID for local deletion", slog.String("id", id), slog.Any("err", err))
			continue
		}
		err = os.Remove(filePath)
		if err == nil {
			logger.Info("Deleted local withdrawn file", slog.String("path", filePath))
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			logger.Error("Failed to delete local withdrawn file", slog.String("path", filePath), slog.Any("err", err))
		}
	}
}

// UploadVulnToGCS marshals a single OSV Vulnerability to JSON and unconditionally uploads it to GCS.
func UploadVulnToGCS(ctx context.Context, bkt *storage.BucketHandle, prefix string, vuln *osvschema.Vulnerability) error {
	if vuln == nil || vuln.GetId() == "" {
		return errors.New("invalid vulnerability provided")
	}

	objectName, err := safeGCSObjectName(prefix, vuln.GetId(), ".json")
	if err != nil {
		return fmt.Errorf("failed to construct GCS object name: %w", err)
	}

	data, err := protojson.MarshalOptions{Indent: "  "}.Marshal(vuln)
	if err != nil {
		return fmt.Errorf("failed to marshal vulnerability %s: %w", vuln.GetId(), err)
	}

	logger.Info("Uploading vulnerability record to GCS", slog.String("id", vuln.GetId()), slog.String("object", objectName))
	reader := bytes.NewReader(data)

	return gcs.UploadToGCS(ctx, bkt, objectName, reader, "application/json", nil)
}

// UploadVulnIfChanged marshals a single OSV Vulnerability to JSON and uploads it to GCS if it has changed.
func UploadVulnIfChanged(ctx context.Context, bkt *storage.BucketHandle, prefix string, vuln *osvschema.Vulnerability) error {
	hexHash, postModifiedBuf, err := prepareVulnUpload(vuln)
	if err != nil {
		return err
	}

	err = uploadIfChanged(ctx, vuln, hexHash, postModifiedBuf, bkt, prefix)
	if errors.Is(err, ErrUploadSkipped) {
		return nil
	}

	return err
}

// UploadMetricsToGCS marshals ConversionMetrics to JSON and uploads it to GCS.
func UploadMetricsToGCS(ctx context.Context, bkt *storage.BucketHandle, prefix string, cveID models.CVEID, metrics *models.ConversionMetrics) error {
	if metrics == nil || cveID == "" {
		return errors.New("invalid metrics or CVE ID provided")
	}

	objectName, err := safeGCSObjectName(prefix, string(cveID), ".metrics.json")
	if err != nil {
		return fmt.Errorf("failed to construct GCS object name for metrics: %w", err)
	}

	data, err := json.MarshalIndent(metrics, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal metrics for %s: %w", cveID, err)
	}

	logger.Debug("Uploading conversion metrics record to GCS", slog.String("id", string(cveID)), slog.String("object", objectName))
	reader := bytes.NewReader(data)

	return gcs.UploadToGCS(ctx, bkt, objectName, reader, "application/json", nil)
}

// UploadVulnIfChangedAsync marshals a single OSV Vulnerability to JSON and schedules it for upload via the Helper pool if it has changed.
func UploadVulnIfChangedAsync(gcsHelper *gcs.Helper, prefix string, vuln *osvschema.Vulnerability) error {
	hexHash, postModifiedBuf, err := prepareVulnUpload(vuln)
	if err != nil {
		return err
	}

	objectName, err := safeGCSObjectName(prefix, vuln.GetId(), ".json")
	if err != nil {
		return fmt.Errorf("failed to construct GCS object name: %w", err)
	}
	gcsHelper.Upload(objectName, bytes.NewReader(postModifiedBuf), hexHash, "application/json")

	return nil
}

// UploadMetricsToGCSAsync marshals ConversionMetrics to JSON and schedules it for upload via the Helper pool.
func UploadMetricsToGCSAsync(gcsHelper *gcs.Helper, prefix string, cveID models.CVEID, metrics *models.ConversionMetrics) error {
	if metrics == nil || cveID == "" {
		return errors.New("invalid metrics or CVE ID provided")
	}

	objectName, err := safeGCSObjectName(prefix, string(cveID), ".metrics.json")
	if err != nil {
		return fmt.Errorf("failed to construct GCS object name for metrics: %w", err)
	}

	data, err := json.MarshalIndent(metrics, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal metrics for %s: %w", cveID, err)
	}

	reader := bytes.NewReader(data)

	gcsHelper.Upload(objectName, reader, "", "application/json")

	return nil
}

// CreateMetricsFile creates the initial file for the metrics record.
func CreateMetricsFile(id models.CVEID, vulnDir string) (*os.File, error) {
	metricsFile, err := SafeLocalFilePath(vulnDir, string(id), ".metrics"+models.Extension)
	if err != nil {
		logger.Error("Invalid CVE ID for metrics file", slog.String("cve", string(id)), slog.Any("err", err))
		return nil, err
	}
	f, err := os.Create(metricsFile)
	if err != nil {
		logger.Info("Failed to open for writing "+metricsFile, slog.String("cve", string(id)), slog.String("path", metricsFile), slog.Any("err", err))
		return nil, err
	}

	return f, nil
}

// CreateOSVFile creates the initial file for the OSV record.
func CreateOSVFile(id models.CVEID, vulnDir string) (*os.File, error) {
	outputFile, err := SafeLocalFilePath(vulnDir, string(id), models.Extension)
	if err != nil {
		logger.Error("Invalid CVE ID for OSV file", slog.String("cve", string(id)), slog.Any("err", err))
		return nil, err
	}

	f, err := os.Create(outputFile)
	if err != nil {
		logger.Info("Failed to open for writing "+outputFile, slog.String("cve", string(id)), slog.String("path", outputFile), slog.Any("err", err))
		return nil, err
	}

	return f, err
}

func WriteMetricsFile(metrics *models.ConversionMetrics, metricsFile *os.File) error {
	marshalledMetrics, err := json.MarshalIndent(&metrics, "", "  ")
	if err != nil {
		logger.Info("Failed to marshal", slog.Any("err", err))
		return err
	}

	_, err = metricsFile.Write(marshalledMetrics)
	if err != nil {
		logger.Warn("Failed to write", slog.String("path", metricsFile.Name()), slog.Any("err", err))
		return fmt.Errorf("failed to write %s: %w", metricsFile.Name(), err)
	}

	metricsFile.Close()

	return nil
}
