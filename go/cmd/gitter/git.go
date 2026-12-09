package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/osv.dev/go/internal/metrics"
	"github.com/google/osv.dev/go/internal/osvutil"
	"github.com/google/osv.dev/go/logger"
)

// maxLogOutputBytes is the maximum length of command output included in debug logs (4 KB),
// preventing overwhelming log entries while preserving useful context.
const maxLogOutputBytes = 4096

type FetchOptions struct {
	ForceUpdate                 bool
	SkipReqConcurrencySemaphore bool
}

// truncateLogOutput truncates command output to maxLogOutputBytes for logging.
func truncateLogOutput(out []byte) string {
	if len(out) <= maxLogOutputBytes {
		return string(out)
	}

	return strings.ToValidUTF8(string(out[:maxLogOutputBytes]), "") + fmt.Sprintf("... [truncated %d bytes]", len(out)-maxLogOutputBytes)
}

// prepareCmd prepares the command with context cancellation handled by sending SIGINT.
func prepareCmd(ctx context.Context, dir string, env []string, name string, args ...string) *exec.Cmd {
	//nolint: gosec // G702: The command arguments are mostly from within gitter
	// The only user controlled input is the repoURL, which is still from internal services
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	// Use SIGINT instead of SIGKILL for graceful shutdown of subprocesses
	cmd.Cancel = func() error {
		logger.DebugContext(ctx, "SIGINT sent to command", slog.String("cmd", name), slog.Any("args", args))
		return cmd.Process.Signal(syscall.SIGINT)
	}
	// Ensure it eventually dies if it ignores SIGINT
	cmd.WaitDelay = shutdownTimeout / 2

	return cmd
}

// runCmd executes a command with context cancellation handled by sending SIGINT.
// It logs cancellation errors separately as requested
func runCmd(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	cmd := prepareCmd(ctx, dir, env, name, args...)
	out, err := cmd.CombinedOutput()

	if err != nil {
		if ctx.Err() != nil {
			// Log separately if cancelled
			logger.DebugContext(ctx, "Command cancelled", slog.String("cmd", name), slog.Any("err", ctx.Err()))
			return out, fmt.Errorf("command %s cancelled: %w", name, ctx.Err())
		}

		return out, fmt.Errorf("command %s failed: %w, output: %s", name, err, out)
	}

	logger.DebugContext(ctx, "Git command executed",
		slog.String("cmd", name),
		slog.Any("args", args),
		slog.String("output", truncateLogOutput(out)),
	)

	return out, nil
}

// gitAllowedProtocols restricts the transport protocols git may use for remote operations.
var gitAllowedProtocols = "http:https:git"

func gitNetworkEnv() []string {
	return []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=" + gitAllowedProtocols,
	}
}

// cloneRepo clones a git repository into repoPath.
func cloneRepo(ctx context.Context, repoURL string, repoPath string) error {
	_, err := runCmd(ctx, "", gitNetworkEnv(), "git", "clone", "--", repoURL, repoPath)
	return err
}

// Attempt to recover from git fetch errors
// Returns true if recovery was attempted and we should retry fetch
func attemptGitRecovery(ctx context.Context, repoPath string, err error) bool {
	if err == nil {
		return false
	}

	// Refname conflict, likely name conflict between local and remote refs
	// We can try removing stale remote-tracking branches and retry
	if isRefConflictError(err) {
		logger.WarnContext(ctx, "Ref conflict detected, running git remote prune origin")
		if _, err := runCmd(ctx, repoPath, nil, "git", "remote", "prune", "origin"); err != nil {
			logger.WarnContext(ctx, "Failed to prune origin", slog.Any("err", err))
			return false
		}

		return true
	}

	// index.lock exists, likely a previous git operation got terminated and wasn't cleaned up properly.
	// We want to reclone as fallback but log a separate warning (for stats)
	if isIndexLockError(err) {
		logger.WarnContext(ctx, "index.lock exists, will reclone instead")
	}

	return false
}

// fetchRepo fetches remote origin and updates origin/HEAD to the remote's default branch.
// --tags is needed because a plain fetch only follows tags that point into fetched branch
// history, and some projects (e.g. php-src) tag each release on a commit no branch contains.
// --force lets a tag that was moved upstream be updated rather than failing the fetch.
// --prune and --prune-tags remove branches and tags that were deleted upstream.
func fetchRepo(ctx context.Context, repoPath string) error {
	_, err := runCmd(ctx, repoPath, gitNetworkEnv(), "git", "-c", "remote.origin.followRemoteHead=always", "fetch", "--tags", "--prune", "--prune-tags", "--force", "origin")
	if err != nil {
		return fmt.Errorf("git fetch failed: %w", err)
	}

	return nil
}

// refreshRepo updates the local repository on disk if it is stale or if forceUpdate is true.
// It clones the repository if it doesn't exist, or fetches it with error recovery and fallback recloning.
func refreshRepo(ctx context.Context, repoURL string, forceUpdate bool) error {
	logger.DebugContext(ctx, "Refreshing repository on disk")
	start := time.Now()

	repoDirName := getRepoDirName(repoURL)
	repoPath := filepath.Join(gitStorePath, repoDirName)

	repoLock := GetRepoLock(repoURL)
	repoLock.Lock()
	defer repoLock.Unlock()

	lastFetchMu.Lock()
	lastFetchTime, ok := lastFetch[repoURL]
	lastFetchMu.Unlock()

	// Check if we need to fetch
	if forceUpdate || !ok || time.Since(lastFetchTime) > fetchTimeout {
		if _, err := os.Stat(filepath.Join(repoPath, ".git")); os.IsNotExist(err) {
			// Clone
			logger.DebugContext(ctx, "Cloning git repository")
			if err := cloneRepo(ctx, repoURL, repoPath); err != nil {
				if !osvutil.IsContextError(err) {
					metrics.RecordGitterDataError(metrics.GitterErrorFetch)
				}

				return fmt.Errorf("git clone failed: %w", err)
			}
		} else {
			// Fetch and reset
			if ok {
				logger.DebugContext(ctx, "Fetching git repository", slog.Duration("sinceLastFetch", time.Since(lastFetchTime)))
			} else {
				logger.DebugContext(ctx, "Fetching git repository")
			}
			err := fetchRepo(ctx, repoPath)

			// Attempt recovery and fallback
			if err != nil {
				logger.WarnContext(ctx, "Initial fetch failed, attempting to recover", slog.Any("err", err))

				// Attempt recovery and retry fetch if successful
				if attemptGitRecovery(ctx, repoPath, err) {
					logger.DebugContext(ctx, "Retrying fetch after recovery")
					err = fetchRepo(ctx, repoPath)
				}

				// If still failing or recovery wasn't attempted, check if we should reclone as a fallback
				if err != nil {
					var reason string
					// isNotFoundError (404) is intentionally omitted here so that
					// if an upstream repository is deleted, the local clone is removed as well, and further attempts to reclone will 404.
					// This ensures we respect the upstream's decision to delete or private the repo, instead of serving stale content indefinitely.
					switch {
					case isAuthError(err):
						reason = "401 Unauthorized / auth error"
					case isForbiddenError(err):
						reason = "403 Forbidden"
					case isRateLimitError(err):
						reason = "upstream rate limit or load"
					case isRemoteHostError(err):
						reason = "remote host or network error"
					case osvutil.IsContextError(err):
						reason = "context cancelled"
					}

					if reason != "" {
						if !osvutil.IsContextError(err) {
							metrics.RecordGitterDataError(metrics.GitterErrorFetch)
						}
						if ok {
							logger.WarnContext(ctx, "Fetch failed due to "+reason+". Using local repo.",
								slog.Duration("sinceLastFetch", time.Since(lastFetchTime)),
								slog.Any("err", err))
						} else {
							logger.WarnContext(ctx, "Fetch failed due to "+reason+". Using local repo.",
								slog.Any("err", err))
						}
						updateLastFetch(repoURL)

						return nil
					}

					logger.WarnContext(ctx, "Fetch failed after recovery attempt, deleting repo and recloning", slog.Any("err", err))
					if err := os.RemoveAll(repoPath); err != nil {
						return fmt.Errorf("failed to remove repo directory for reclone: %w", err)
					}

					logger.DebugContext(ctx, "Cloning git repository after fallback")
					if err := cloneRepo(ctx, repoURL, repoPath); err != nil {
						if !osvutil.IsContextError(err) {
							metrics.RecordGitterDataError(metrics.GitterErrorFetch)
						}

						return fmt.Errorf("git clone failed after fallback: %w", err)
					}
				}
			}
		}

		updateLastFetch(repoURL)
	}

	// Double check if the git directory exist
	_, err := os.Stat(filepath.Join(repoPath, ".git"))
	if err != nil {
		if os.IsNotExist(err) {
			deleteLastFetch(repoURL)
		}

		return fmt.Errorf("failed to read file: %w", err)
	}

	logger.DebugContext(ctx, "Repository refresh completed", slog.Duration("duration", time.Since(start)))

	return nil
}

// SyncRepoOnDisk syncs/updates the repository on disk and returns a Repository struct with repoPath set.
// Skips the expensive LoadRepository (commit graph building and patch ID calculation).
func SyncRepoOnDisk(ctx context.Context, repoURL string, opts FetchOptions) (*Repository, error) {
	_, err, _ := gFetch.Do(repoURL, func() (any, error) {
		return runWithConcurrencyControl(ctx, opts.SkipReqConcurrencySemaphore, func() (any, error) {
			err := refreshRepo(ctx, repoURL, opts.ForceUpdate)
			return nil, err
		})
	})
	if err != nil {
		return nil, err
	}

	return NewRepository(repoURL), nil
}

// LoadRepo handles fetching and loading of a repository into RAM (commit graph, patch IDs).
// If opts.ForceUpdate is false, it will use the in-memory cache if available.
func LoadRepo(ctx context.Context, repoURL string, opts FetchOptions) (*Repository, error) {
	repoDirName := getRepoDirName(repoURL)
	repoPath := filepath.Join(gitStorePath, repoDirName)

	if !opts.ForceUpdate {
		if repo, ok := repoCache.Get(repoURL); ok {
			// repoCache.Get() will not return expired items, so we can safely return the repo
			logger.DebugContext(ctx, "Repository already in cache, skipping fetch and load")
			return repo, nil
		}
	}

	if _, err := SyncRepoOnDisk(ctx, repoURL, opts); err != nil {
		return nil, err
	}

	repoAny, err, _ := gLoad.Do(repoURL, func() (any, error) {
		return runWithConcurrencyControl(ctx, opts.SkipReqConcurrencySemaphore, func() (any, error) {
			repoLock := GetRepoLock(repoURL)
			repoLock.RLock()
			defer repoLock.RUnlock()

			repo, err := LoadRepository(ctx, repoPath)
			if err != nil {
				logger.WarnContext(ctx, "Failed to load repository", slog.Any("error", err))
			}

			return repo, err
		})
	})
	if err != nil {
		return nil, err
	}
	repo := repoAny.(*Repository)
	repoCache.SetWithTTL(repoURL, repo, 0, repoTTL)

	return repo, nil
}

// ArchiveRepo compresses git repository into a blob
func ArchiveRepo(ctx context.Context, repoURL string) ([]byte, error) {
	repoDirName := getRepoDirName(repoURL)
	archiveName := repoDirName + ".zst"
	if !filepath.IsLocal(archiveName) || strings.ContainsAny(archiveName, "/\\") {
		return nil, fmt.Errorf("invalid archive path: %q", archiveName)
	}
	repoPath := filepath.Join(gitStorePath, repoDirName)
	archivePath := filepath.Join(gitStorePath, archiveName)

	root, err := os.OpenRoot(gitStorePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open git store root: %w", err)
	}
	defer root.Close()

	repoLock := GetRepoLock(repoURL)
	repoLock.Lock()
	defer repoLock.Unlock()

	lastFetchMu.Lock()
	lastFetchTime := lastFetch[repoURL]
	lastFetchMu.Unlock()

	// Check if archive needs update
	// We update if archive does not exist OR if it is older than the last fetch
	stats, err := root.Stat(archiveName)
	if os.IsNotExist(err) || (err == nil && stats.ModTime().Before(lastFetchTime)) {
		logger.DebugContext(ctx, "Archiving git blob")
		startArchive := time.Now()

		// Reset working tree to origin/HEAD before creating archive
		if _, err := runCmd(ctx, repoPath, nil, "git", "reset", "--hard", "origin/HEAD"); err != nil {
			return nil, fmt.Errorf("git reset failed: %w", err)
		}

		// Archive
		// tar --zstd -cf <archivePath> -C "<gitStorePath>/<repoDirName>" .
		// using -C to archive the relative path so it unzips nicely
		_, err := runCmd(ctx, "", nil, "tar", "--zstd", "-cf", archivePath, "-C", repoPath, ".")
		if err != nil {
			return nil, fmt.Errorf("tar zstd failed: %w", err)
		}
		logger.DebugContext(ctx, "Archiving git blob completed", slog.Duration("duration", time.Since(startArchive)))
	}

	// If the context is cancelled, still do the fetching stuff, just don't bother returning the result
	// As we can still cache the result and reply faster next time.
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	fileData, err := root.ReadFile(archiveName)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	return fileData, nil
}
