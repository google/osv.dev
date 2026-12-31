package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/google/osv.dev/go/internal/gitter/pb/repository"
	"github.com/google/osv.dev/go/internal/metrics"
	"github.com/google/osv.dev/go/logger"
	"golang.org/x/sync/errgroup"
)

const emptyTreeSHA1 = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

type SHA1 [20]byte

type Commit struct {
	Hash    SHA1
	PatchID SHA1
	Parents []int
	Tags    []string
}

// Repository holds the commit graph and other details for a git repository.
type Repository struct {
	// Protects patchIDToCommits during parallel patch ID calculations
	patchIDMu sync.Mutex
	// Remote URL for this repository
	URL string
	// Path to the .git directory within gitter's working dir
	repoPath string
	// All commits in the repository (the array index is used as the commit index below)
	commits []*Commit
	// Adjacency list: Parent index -> []Children indexes
	commitGraph [][]int
	// Map of commit hash to its index in the commits slice
	hashToIndex map[SHA1]int
	// Store tags to commit index
	tagToCommit map[string]int
	// Non-tag refs (e.g. "origin/main", "origin/release/v1.0.0", "HEAD -> main") pointing to each commit index.
	// Used by tag spur resolution to distinguish active branches from old release branches left on dead-end release tags.
	branchHeads map[int][]string
	// For cherry-pick detection: PatchID -> []commit indexes
	patchIDToCommits map[SHA1][]int
	// Root commits (commits with no parents)
	// In a typical repository this is the initial commit
	rootCommits []int
}

const (
	// gitLogGraphFormat formats commits for building the commit graph and patch IDs:
	// %H commit hash; %P parent hashes; %D:refs (tab delimited)
	// We use \x09 (tab) as delimiter because it is disallowed in git refs and won't appear in hashes
	gitLogGraphFormat = "%H%x09%P%x09%D"

	commitMetadataTag = "---COMMIT-METADATA---"
	commitDiffTag     = "---COMMIT-DIFF---"

	// gitLogCommitDiffsFormat formats commit records for ListCommits:
	// Format goes like this:
	// %x1e (record separator) ---COMMIT-METADATA---
	// Metadata: %H (hash); %ct (commit timestamp); %B (raw commit message body)
	// %x00 (NUL byte) ---COMMIT-DIFF---
	// The file diffs output
	gitLogCommitDiffsFormat = "%x1e" + commitMetadataTag + "%n%H%n%ct%n%B%x00" + commitDiffTag + "%n"

	// Delimiters for metadata/diff extraction in ListCommits.
	commitMetadataMarker = "\x1e" + commitMetadataTag + "\n"
	commitDiffMarker     = "\x00" + commitDiffTag + "\n"
	// Maximum number of concurrent workers for patch ID calculation.
	maxPatchIDWorkers = 16
)

// NewRepository initializes a new Repository struct from a URL.
// If the repository is cloned locally, repoPath is set. Otherwise it remains empty.
func NewRepository(url string) *Repository {
	r := &Repository{
		URL:              url,
		hashToIndex:      make(map[SHA1]int),
		tagToCommit:      make(map[string]int),
		branchHeads:      make(map[int][]string),
		patchIDToCommits: make(map[SHA1][]int),
	}

	repoDirName := getRepoDirName(url)
	path := filepath.Join(gitStorePath, repoDirName)

	// Only if the repo is cloned locally, set repoPath
	if _, err := os.Stat(filepath.Join(path, ".git")); err == nil {
		r.repoPath = path
	}

	return r
}

// LoadRepository loads a repo from disk into memory.
func LoadRepository(ctx context.Context, repoPath string) (*Repository, error) {
	repo := &Repository{
		repoPath:         repoPath,
		hashToIndex:      make(map[SHA1]int),
		tagToCommit:      make(map[string]int),
		branchHeads:      make(map[int][]string),
		patchIDToCommits: make(map[SHA1][]int),
	}

	cachePath := repoPath + ".pb"
	var cache *pb.RepositoryCache

	// Load cache pb file of the repo if exist
	if c, err := loadRepositoryCache(cachePath); err == nil {
		cache = c
		logger.DebugContext(ctx, "Loaded repository cache", slog.Int("commits", len(cache.GetCommits())))
	} else {
		if errors.Is(err, os.ErrNotExist) {
			// It's fine if cache doesn't exist, log it just in case
			logger.DebugContext(ctx, "No repository cache found")
		} else {
			return nil, fmt.Errorf("failed to load repository cache: %w", err)
		}
	}

	// Commit graph is built from scratch every time
	newCommits, err := repo.buildCommitGraph(ctx, cache)
	if err != nil {
		return nil, fmt.Errorf("failed to build commit graph: %w", err)
	}

	var patchIDErr error
	if len(newCommits) > 0 {
		patchIDErr = repo.calculatePatchIDs(ctx, newCommits)
	}

	// If error is anything other than context cancel/timeout, exit early without saving
	if patchIDErr != nil && !errors.Is(ctx.Err(), context.Canceled) && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("failed to calculate patch id for commits: %w", patchIDErr)
	}

	// Save cache
	patchIDCount, err := saveRepositoryCache(cachePath, repo)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to save repository cache", slog.Any("err", err))
	}

	if patchIDErr != nil {
		return nil, fmt.Errorf("failed to fully calculate patch id for commits: %w, saved %d", patchIDErr, patchIDCount)
	}

	return repo, nil
}

// getOrCreateIndex returns the index for a given commit hash.
// If the hash is new, it creates a new barebone commit and expands the graph structure to accommodate it.
func (r *Repository) getOrCreateIndex(hash SHA1) int {
	// Check if we've already assigned an index to this hash
	if idx, ok := r.hashToIndex[hash]; ok {
		return idx
	}

	idx := len(r.commits)
	r.commits = append(r.commits, &Commit{Hash: hash})
	r.hashToIndex[hash] = idx
	// Expand the commitGraph (adjacency list) to match the commits slice.
	r.commitGraph = append(r.commitGraph, nil)

	return idx
}

// buildCommitGraph builds the commit graph and associate commit details from scratch
// Returns a list of new commit indexes that don't have cached Patch IDs.
// The new commit list is in reverse chronological order based on commit date (the default for git log).
func (r *Repository) buildCommitGraph(ctx context.Context, cache *pb.RepositoryCache) ([]int, error) {
	logger.DebugContext(ctx, "Starting commit graph construction")
	start := time.Now()

	// Build cache map
	cachedPatchIDs := make(map[SHA1]SHA1)
	if cache != nil {
		commits := cache.GetCommits()
		for _, c := range commits {
			h := c.GetHash()
			pid := c.GetPatchId()
			if len(h) == 20 && len(pid) == 20 {
				cachedPatchIDs[SHA1(h)] = SHA1(pid)
			}
		}
	}
	var newCommits []int

	// Temp outFile for git log output
	tmpFile, err := os.CreateTemp(r.repoPath, "git-log.out")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp file: %w", err)
	}
	defer os.Remove(tmpFile.Name())
	// Safeguard for early returns / context cancellation
	defer tmpFile.Close()

	// `git log --all --full-history --sparse --format=%H%x09%P%x09%D`
	// --all: all branches
	// --full-history + --sparse: full-history alone still prunes TREESAME commit so we combine that with --sparse to actually get the full history of a repository
	// Redirecting to a file is faster than git binary's own --output flag or streaming into memory.
	cmd := prepareCmd(ctx, r.repoPath, nil, "git", "log", "--all", "--full-history", "--sparse", "--format="+gitLogGraphFormat)
	cmd.Stdout = tmpFile
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			logger.DebugContext(ctx, "Command cancelled", slog.String("cmd", "git log"), slog.Any("err", ctx.Err()))
			return nil, fmt.Errorf("command git log cancelled: %w", ctx.Err())
		}

		return nil, fmt.Errorf("failed to run git log: %w, stderr: %s", err, stderr.String())
	}
	_ = tmpFile.Close()

	// Read git log output
	file, err := os.Open(tmpFile.Name())
	if err != nil {
		return nil, fmt.Errorf("failed to open git-log.out: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		// Handle context cancel within the loop to exit faster if we're processing a very large repo
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Example of a line of git log output
		// 4c9bdbf0e2d45a5297cc080c3ebe809c0cca3581		bc0e4b4c4dbf7932fab7d264929d4d820e82c817 65be82edcdbc5aa6eeea23655cc96b5c84547d3b		upstream/master, upstream/HEAD\n
		// Corresponds to: commit hash \t parent hashes (space delimited) \t refs (comma delimited)
		line := scanner.Text()
		commitInfo := strings.Split(line, "\t")

		var childHash SHA1
		parentHashes := []SHA1{}
		tags := []string{}
		var branchRefs []string

		switch len(commitInfo) {
		case 3:
			// refs are separated by commas
			rawRefs := strings.Split(commitInfo[2], ", ")
			for _, ref := range rawRefs {
				if ref == "" {
					continue
				}
				if after, ok := strings.CutPrefix(ref, "tag: "); ok {
					tags = append(tags, after)
				} else {
					branchRefs = append(branchRefs, ref)
				}
			}

			fallthrough
		case 2:
			// parent hashes are separated by spaces
			parents := strings.Fields(commitInfo[1])
			for _, parent := range parents {
				hash, err := hex.DecodeString(parent)
				if err != nil {
					logger.WarnContext(ctx, "Failed to decode hash", slog.String("parent", parent), slog.Any("err", err))
					continue
				}
				parentHashes = append(parentHashes, SHA1(hash))
			}

			fallthrough
		case 1:
			hash, err := hex.DecodeString(commitInfo[0])
			if err != nil {
				logger.WarnContext(ctx, "Failed to decode hash", slog.String("child", commitInfo[0]), slog.Any("err", err))
				continue
			}
			childHash = SHA1(hash)
		default:
			// No line should be completely empty (doesn't even have a commit hash)
			logger.WarnContext(ctx, "Invalid commit info", slog.String("line", line))
			continue
		}

		childIdx := r.getOrCreateIndex(childHash)
		commit := r.commits[childIdx]
		commit.Tags = tags
		if len(branchRefs) > 0 {
			r.branchHeads[childIdx] = branchRefs
		}

		// We want to keep the root commit (no parent) easily accessible for introduced=0
		if len(parentHashes) == 0 {
			r.rootCommits = append(r.rootCommits, childIdx)
		}

		// Add commit to graph (parent -> []child)
		for _, parentHash := range parentHashes {
			parentIdx := r.getOrCreateIndex(parentHash)
			commit.Parents = append(commit.Parents, parentIdx)

			r.commitGraph[parentIdx] = append(r.commitGraph[parentIdx], childIdx)
		}

		if patchID, ok := cachedPatchIDs[childHash]; ok {
			// Assign saved patch ID to commit details and map if found
			commit.PatchID = patchID
			// Also populate patchIDToCommits map
			r.patchIDToCommits[patchID] = append(r.patchIDToCommits[patchID], childIdx)
		} else {
			// Add to slice for patch ID to be generated later
			newCommits = append(newCommits, childIdx)
		}

		// Also populate the tag-to-commit map
		for _, tag := range tags {
			r.tagToCommit[tag] = childIdx
		}
	}

	logger.DebugContext(ctx, "Commit graph construction completed", slog.Int("new_commits", len(newCommits)), slog.Duration("duration", time.Since(start)))

	return newCommits, nil
}

// calculatePatchIDs calculates patch IDs only for the specific commits provided.
// Commits should be passed in order if possible. Processing linear commits sequentially improves performance slightly (in the 'git show' commands).
func (r *Repository) calculatePatchIDs(ctx context.Context, commits []int) error {
	if len(commits) == 0 {
		return nil
	}

	logger.DebugContext(ctx, "Starting patch ID calculation")
	start := time.Now()

	numWorkers := min(len(commits), maxPatchIDWorkers)
	chunkSize := len(commits) / numWorkers

	errg, ctx := errgroup.WithContext(ctx)

	// Splitting the commits into chunks for parallel processing while maintaining commit order
	for i := range numWorkers {
		start := i * chunkSize
		end := start + chunkSize
		// Last worker takes the remainder
		if i == numWorkers-1 {
			end = len(commits)
		}

		errg.Go(func() error {
			return r.calculatePatchIDsWorker(ctx, commits[start:end])
		})
	}

	if err := errg.Wait(); err != nil {
		return fmt.Errorf("failed to calculate patch IDs: %w", err)
	}

	logger.DebugContext(ctx, "Patch ID calculation completed", slog.Int("commits", len(commits)), slog.Duration("duration", time.Since(start)))

	return nil
}

// calculatePatchIDsWorker calculates patch IDs and update CommitDetail and patchIDToCommits map.
// Essentially running `git show <flags> <commit hash> | git patch-id --stable`
func (r *Repository) calculatePatchIDsWorker(ctx context.Context, chunk []int) error {
	// Prepare git commands
	// `git show --stdin --patch --first-parent --no-color`:
	// --patch to show diffs in a format that can be directly piped into `git patch-id`
	// --first-parent: when there are multiple parents (e.g. a merge commit), full diff with respect to first parent (usually the main / master branch)
	cmdShow := prepareCmd(ctx, r.repoPath, nil, "git", "show", "--stdin", "--patch", "--first-parent", "--no-color")
	// `git patch-id --stable`:
	// --stable ensures that reordering file diffs does not affect the patch ID
	cmdPatchID := prepareCmd(ctx, r.repoPath, nil, "git", "patch-id", "--stable")

	// Pipe the git show with git patch-id
	in, err := cmdShow.StdinPipe()
	if err != nil {
		return fmt.Errorf("git show stdin pipe error: %w", err)
	}

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("inter-process pipe error: %w", err)
	}
	defer rPipe.Close()
	// wPipe should be closed in the goroutine where we wait for git show
	// But keeping this defer as a failsafe
	defer wPipe.Close()

	cmdShow.Stdout = wPipe
	cmdPatchID.Stdin = rPipe

	out, err := cmdPatchID.StdoutPipe()
	if err != nil {
		return fmt.Errorf("git patch-id stdout pipe error: %w", err)
	}

	// Start the processes
	if err := cmdShow.Start(); err != nil {
		return fmt.Errorf("failed to start git show: %w", err)
	}
	if err := cmdPatchID.Start(); err != nil {
		return fmt.Errorf("failed to start git patch-id: %w", err)
	}

	// Channel to capture errors from git show
	showErrChan := make(chan error, 1)

	// Write hashes to git show stdin
	go func() {
		defer in.Close()
		for _, idx := range chunk {
			// Handle context cancel
			if ctx.Err() != nil {
				return
			}
			hash := r.commits[idx].Hash
			fmt.Fprintf(in, "%s\n", hex.EncodeToString(hash[:]))
		}
	}()

	// Wait for git show to finish
	go func() {
		err := cmdShow.Wait()
		showErrChan <- err
		wPipe.Close() // close pipe to send EOF to git patch-id
	}()

	// Read results from stdout of git patch-id
	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		// Handle context cancel to exit faster as this can be a long process
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Format of git patch-id result: <patch ID> <commit hash>
		line := scanner.Text()

		// The whole output of git patch-id will be empty if there is no diff (e.g. empty commit), it is safe to just continue
		if line == "" {
			continue
		}

		patchInfo := strings.Fields(line)
		// --first-parent flag in git show should have prevented git patch-id from returning multiple lines of patch IDs
		// return error if this still happens
		if len(patchInfo) != 2 {
			return fmt.Errorf("invalid patch ID format: %s", line)
		}

		patchIDBytes, err := hex.DecodeString(patchInfo[0])
		if err != nil {
			return fmt.Errorf("failed to decode patch ID: %w", err)
		}
		patchID := SHA1(patchIDBytes)

		hashBytes, err := hex.DecodeString(patchInfo[1])
		if err != nil {
			return fmt.Errorf("failed to decode commit hash: %w", err)
		}
		hash := SHA1(hashBytes)

		r.updatePatchID(hash, patchID)
	}

	// Wait for git patch-id to finish
	if err := cmdPatchID.Wait(); err != nil {
		return fmt.Errorf("failed to finish git patch-id: %w", err)
	}

	// Wait for git show to finish
	if err := <-showErrChan; err != nil {
		return fmt.Errorf("failed to finish git show: %w", err)
	}

	return nil
}

// updatePatchID updates the PatchID for a given commit and adds it to the patchIDToCommits map.
func (r *Repository) updatePatchID(commitHash, patchID SHA1) {
	r.patchIDMu.Lock()
	defer r.patchIDMu.Unlock()

	idx, ok := r.hashToIndex[commitHash]
	if !ok {
		// This should never happen because we only call git patch-id on commits we see when building commit graph.
		return
	}
	commit := r.commits[idx]
	commit.PatchID = patchID

	r.patchIDToCommits[patchID] = append(r.patchIDToCommits[patchID], idx)
}

// parseHashes converts a slice of string hashes into a slice of commit indexes.
func (r *Repository) parseHashes(ctx context.Context, hashesStr []string) []int {
	indices := make([]int, 0, len(hashesStr))
	addedRoot := false // Only add root commits once if multiple intro=0 are provided

	for _, hash := range hashesStr {
		if hash == "0" {
			if !addedRoot {
				indices = append(indices, r.rootCommits...)
				addedRoot = true
			}

			continue
		}

		hashBytes, err := hex.DecodeString(hash)
		// Log error but continue with the rest of the hashes if a commit hash is invalid
		if err != nil {
			logger.WarnContext(ctx, "Failed to decode commit hash", slog.String("hash", hash), slog.Any("err", err))
			metrics.RecordGitterDataError(metrics.GitterErrorBadHash)

			continue
		}
		if len(hashBytes) != 20 {
			logger.WarnContext(ctx, "Invalid hash length", slog.String("hash", hash), slog.Int("len", len(hashBytes)))
			metrics.RecordGitterDataError(metrics.GitterErrorBadHash)

			continue
		}

		h := SHA1(hashBytes)
		if idx, ok := r.hashToIndex[h]; ok {
			indices = append(indices, idx)
		} else {
			logger.WarnContext(ctx, "commit hash not found in repository", slog.String("hash", hash))
			metrics.RecordGitterDataError(metrics.GitterErrorBadHash)
		}
	}

	return indices
}

// hexHashes converts a slice of commit indices into a slice of their hex string hashes.
func (r *Repository) hexHashes(indices []int) []string {
	if len(indices) == 0 {
		return nil
	}
	hashes := make([]string, 0, len(indices))
	for _, idx := range indices {
		hashes = append(hashes, hex.EncodeToString(r.commits[idx].Hash[:]))
	}

	return hashes
}

// expandByCherrypick finds cherry picked commits that have the same Patch ID as the input commits.
// It returns a slice of commit indices of only the new commits
func (r *Repository) expandByCherrypick(commits []int) []int {
	// Track seen commits to avoid duplicates and exclude original input commits.
	seen := make([]bool, len(r.commits))
	for _, idx := range commits {
		seen[idx] = true
	}

	var cherrypicked []int
	for _, idx := range commits {
		pid := r.commits[idx].PatchID
		if pid == (SHA1{}) {
			// A commit made with --allow-empty could have no file diff and therefore a 0 patch ID
			continue
		}

		// Add equivalent commits with the same patch ID
		for _, eqIdx := range r.patchIDToCommits[pid] {
			if !seen[eqIdx] {
				seen[eqIdx] = true
				cherrypicked = append(cherrypicked, eqIdx)
			}
		}
	}

	return cherrypicked
}

// findAncestorRoots returns the subset of r.rootCommits that are ancestors of any of the input commits.
// It performs a BFS from the input commits (e.g. fixed and last_affected) to find reachable roots.
func (r *Repository) findAncestorRoots(from []int) []int {
	visited := make([]bool, len(r.commits))
	queue := make([]int, 0, len(from))
	foundRoots := make([]int, 0, len(r.rootCommits))

	for _, idx := range from {
		if !visited[idx] {
			visited[idx] = true
			queue = append(queue, idx)
		}
	}

	for len(queue) > 0 {
		if len(foundRoots) == len(r.rootCommits) {
			// All roots are found, we can terminate early
			break
		}

		curr := queue[0]
		queue = queue[1:]

		if len(r.commits[curr].Parents) == 0 {
			foundRoots = append(foundRoots, curr)
		}

		for _, pIdx := range r.commits[curr].Parents {
			if !visited[pIdx] {
				visited[pIdx] = true
				queue = append(queue, pIdx)
			}
		}
	}

	return foundRoots
}

// Tag spur resolution handles repos (like php-src) that tag releases on short dead-end
// branches ("spurs") instead of directly on their main/release branches. Because a tagged
// leaf has no children, a forward walk from an INTRODUCED leaf cannot reach later affected
// commits, and a FIXED or LAST_AFFECTED leaf cannot stop traversal from continuing along
// the parent branch.

// normalizeNameForTagMatch normalizes a ref or tag name so branch and tag names can be compared consistently.
func normalizeNameForTagMatch(name string) string {
	// Strip remote or folder prefixes (e.g. "origin/release/v1.2.3" -> "v1.2.3").
	if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
		name = name[idx+1:]
	}
	name = strings.ToLower(name)
	// Strip an optional leading 'v' before a version digit (e.g. "v1.2.3" -> "1.2.3").
	if len(name) > 1 && name[0] == 'v' && name[1] >= '0' && name[1] <= '9' {
		name = name[1:]
	}

	return name
}

// normalizeBranchRefForTagMatch normalizes a branch ref name for comparison against release tags.
// Returns false for symbolic HEAD refs so they are always treated as active branches.
func normalizeBranchRefForTagMatch(ref string) (string, bool) {
	// Symbolic HEAD refs (e.g. "HEAD", "origin/HEAD") never correspond to an old release branch.
	if ref == "HEAD" || strings.HasSuffix(ref, "/HEAD") || strings.Contains(ref, "/HEAD -> ") {
		return "", false
	}
	// Strip local checkout prefix (e.g. "HEAD -> main" -> "main").
	ref = strings.TrimPrefix(ref, "HEAD -> ")
	norm := normalizeNameForTagMatch(ref)
	if norm == "" {
		return "", false
	}

	return norm, true
}

// hasActiveBranchHead reports whether commitIdx is pointed to by an active branch head.
// An active branch head is a continuing branch (e.g. "origin/main", "origin/release-1.0"), as opposed to an old release branch left on a tag spur (e.g. "origin/v1.0.0" for tag "v1.0.0").
// It is done by comparing each normalized branch ref on commitIdx against leafTags; any non-matching ref means an active branch.
func (r *Repository) hasActiveBranchHead(commitIdx int, leafTags []string) bool {
	refs := r.branchHeads[commitIdx]
	if len(refs) == 0 {
		return false
	}
	for _, ref := range refs {
		normRef, ok := normalizeBranchRefForTagMatch(ref)
		// Symbolic HEAD refs can't match a release tag, so treat them as active.
		if !ok {
			return true
		}
		matched := false
		for _, tag := range leafTags {
			if normRef == normalizeNameForTagMatch(tag) {
				matched = true
				break
			}
		}
		// Found a branch ref that does not match any tag on this release spur.
		if !matched {
			return true
		}
	}

	return false
}

// findTagSpurFork walks backward along first parents from a tagged leaf commit (up to maxLength steps) to find where the release spur branched off its parent branch.
// Returns (forkIdx, spurEntry, true), where forkIdx is the parent-branch commit and spurEntry is the first commit of the spur.
func (r *Repository) findTagSpurFork(commitIdx, maxLength int) (int, int, bool) {
	if maxLength <= 0 || commitIdx < 0 || commitIdx >= len(r.commits) || commitIdx >= len(r.commitGraph) {
		return 0, 0, false
	}
	leafTags := r.commits[commitIdx].Tags
	// Only resolve dead-end tagged leaves; interior on-branch commits and untagged leaves are unchanged.
	if len(r.commitGraph[commitIdx]) > 0 || len(leafTags) == 0 {
		return 0, 0, false
	}
	// Do not climb off an active branch tip (e.g. "origin/main" carrying tag "v2.0.0"), while still allowing an old release branch matching the tag (e.g. "origin/v2.0.0").
	if r.hasActiveBranchHead(commitIdx, leafTags) {
		return 0, 0, false
	}

	curr := commitIdx
	for range maxLength {
		parents := r.commits[curr].Parents
		// Reached a root commit with no qualifying fork along the path.
		if len(parents) == 0 {
			return 0, 0, false
		}
		forkCandidate := parents[0]

		for _, sibling := range r.commitGraph[forkCandidate] {
			if sibling == curr {
				continue
			}
			if r.isBranchContinuation(forkCandidate, sibling, maxLength) {
				return forkCandidate, curr, true
			}
		}

		// Stop before climbing past an active branch head with no continuing sibling yet (e.g. a freshly cut release spur off "origin/release-1.0" before any follow-up commits land).
		if r.hasActiveBranchHead(forkCandidate, leafTags) {
			return 0, 0, false
		}

		curr = forkCandidate
	}

	return 0, 0, false
}

// isBranchContinuation reports whether sibling directly continues forkIdx's own branch
// (rather than being a cross-branch merge or a throwaway RC tag spur).
func (r *Repository) isBranchContinuation(forkIdx, sibling, maxLength int) bool {
	// Must have forkIdx as its first parent: a non-first-parent merge means forkIdx was merged
	// into another branch rather than continuing its own (nor carrying fixes made on the spur).
	parents := r.commits[sibling].Parents
	if len(parents) == 0 || parents[0] != forkIdx {
		return false
	}

	// Exclude dead-end tag-only chains (e.g. sibling RC spurs cut from the same fork).
	return !r.isTagOnlyChain(sibling, maxLength)
}

// isTagOnlyChain reports whether idx starts a short dead-end release tag chain (such as an RC spur) rather than a real continuing branch.
// Returns true only if following single children reaches a tagged leaf within maxLength commits without splitting or passing through an active branch head.
func (r *Repository) isTagOnlyChain(idx, maxLength int) bool {
	var branchHeadCommits []int
	curr := idx
	for range maxLength {
		// Record any commits with branch refs along the chain; we can only check if they match the leaf's tags once we reach the leaf.
		if len(r.branchHeads[curr]) > 0 {
			branchHeadCommits = append(branchHeadCommits, curr)
		}
		children := r.commitGraph[curr]
		// Reached a dead-end leaf: it counts as a tag-only chain only if it is tagged and none of the recorded branch refs belong to an active branch.
		if len(children) == 0 {
			leafTags := r.commits[curr].Tags
			if len(leafTags) == 0 {
				return false
			}
			for _, bhIdx := range branchHeadCommits {
				if r.hasActiveBranchHead(bhIdx, leafTags) {
					return false
				}
			}

			return true
		}
		// Chain splits further (e.g. a sub-fork or diamond merge): conservatively treat as a real branch.
		if len(children) > 1 {
			return false
		}
		curr = children[0]
	}

	return false
}

// resolveTagSpurContinuations returns extra parent-branch commits to mark as FIXED for
// FIXED or LAST_AFFECTED events that land on off-branch tag leaves.
// Marks the parent branch's continuing child after the fork (not the fork commit or spur
// itself) so earlier sibling tags (like RCs) and LAST_AFFECTED tags stay affected.
func (r *Repository) resolveTagSpurContinuations(events, introduced []int, maxLength int) []int {
	if len(events) == 0 {
		return nil
	}

	introSet := make(map[int]struct{}, len(introduced))
	for _, idx := range introduced {
		introSet[idx] = struct{}{}
	}

	seen := make(map[int]struct{}, len(events))
	var extraFixes []int
	for _, idx := range events {
		forkIdx, spurEntry, ok := r.findTagSpurFork(idx, maxLength)
		if !ok {
			continue
		}

		for _, sibling := range r.commitGraph[forkIdx] {
			// Skip the tag's own spur so earlier spur tags (e.g. RC2) and LAST_AFFECTED leaves stay affected.
			if sibling == spurEntry {
				continue
			}
			if !r.isBranchContinuation(forkIdx, sibling, maxLength) {
				continue
			}
			// Skip if an INTRODUCED event starts at sibling (e.g. an adjacent regression FIXED: tag0, INTRODUCED: tag1),
			// otherwise shifting the fix boundary forward to sibling would cancel out the new range.
			if _, isIntro := introSet[sibling]; isIntro {
				continue
			}
			if _, exists := seen[sibling]; exists {
				continue
			}

			seen[sibling] = struct{}{}
			extraFixes = append(extraFixes, sibling)
		}
	}

	return extraFixes
}

// resolveTagSpurIntroduced returns extra parent-branch fork commits to add to INTRODUCED for
// off-branch tag leaves, so forward BFS covers both the spur and later commits on the parent
// branch.
func (r *Repository) resolveTagSpurIntroduced(introduced, allFixes, lastAffected []int, maxLength int) []int {
	if len(introduced) == 0 {
		return nil
	}

	skipSet := make(map[int]struct{}, len(allFixes)+len(lastAffected))
	for _, idx := range allFixes {
		skipSet[idx] = struct{}{}
	}
	// lastAffected is passed separately because allFixes only holds children of lastAffected
	// (never lastAffected itself — and leaf tags have 0 children).
	for _, idx := range lastAffected {
		skipSet[idx] = struct{}{}
	}
	seen := make(map[int]struct{}, len(introduced))
	for _, idx := range introduced {
		seen[idx] = struct{}{}
	}

	var extraIntro []int
	for _, idx := range introduced {
		// Skip expanding to forkIdx when idx is already in allFixes (INTRODUCED == FIXED) or
		// lastAffected (INTRODUCED == LAST_AFFECTED). In the latter case idx itself still stays
		// in introduced (matching normal on-branch [X, X] -> [X]); jumping back to forkIdx would
		// leak into ancestors, upward-merged branches, or walk unboundedly if ResolveTagSpurLastAffected is off.
		if _, skip := skipSet[idx]; skip {
			continue
		}

		forkIdx, _, ok := r.findTagSpurFork(idx, maxLength)
		if !ok {
			continue
		}
		// Skip if any commit along the spur up to and including forkIdx is in allFixes or
		// lastAffected (e.g. FIXED or LAST_AFFECTED on an interior spur commit or main0),
		// so we don't jump back over an intervening fix boundary onto the parent branch.
		blocked := false
		for curr := idx; curr != forkIdx; {
			curr = r.commits[curr].Parents[0]
			if _, skip := skipSet[curr]; skip {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		// Avoid adding duplicate fork commits (or a fork already present in introduced).
		if _, exists := seen[forkIdx]; exists {
			continue
		}

		seen[forkIdx] = struct{}{}
		extraIntro = append(extraIntro, forkIdx)
	}

	return extraIntro
}

type cherrypickedHashes struct {
	Introduced []string
	Fixed      []string
	Limit      []string
}

type resolvedEvents struct {
	// Introduced commits (from input) + cherry-picked intro commits + resolved roots (intro=0)
	// + parent-branch fork commits for introduced tag spurs if ResolveTagSpurIntroduced is enabled.
	introduced []int
	// Fixed commits (from input) + children of last_affected commits + cherry-picked fixed commits
	// + fork continuation children for fixed/last_affected tag spurs if enabled.
	allFixes []int
	// Cherrypicked commit hash strings (excluding original input commits)
	cherrypicked cherrypickedHashes
}

// resolveEvents parses and expands SeparatedEvents into lists of introduced and fixed commits
// In case of intro=0, it will not include root commits that are not ancestors of any fixed or last_affected commits
func (r *Repository) resolveEvents(ctx context.Context, se *SeparatedEvents, opts AffectedWalkOptions) resolvedEvents {
	// Parsing and expanding fixed events first because we need them to find relevant roots for intro=0
	fixed := r.parseHashes(ctx, se.Fixed)
	lastAffected := r.parseHashes(ctx, se.LastAffected)

	var cherrypickedFixedHashes []string
	// lastAffected should not be expanded because it does not imply a "fix" commit that can be cherrypicked to other branches
	if opts.CherrypickFixed {
		newFixed := r.expandByCherrypick(fixed)
		cherrypickedFixedHashes = r.hexHashes(newFixed)
		fixed = append(fixed, newFixed...)
	}

	// Fixed commits and children of last affected are both in this list
	// For graph traversal sake they are both considered the fix
	allFixes := make([]int, 0, len(fixed)+len(lastAffected))
	allFixes = append(allFixes, fixed...)
	for _, idx := range lastAffected {
		if idx < len(r.commitGraph) {
			allFixes = append(allFixes, r.commitGraph[idx]...)
		}
	}

	hasIntroZero := false
	filteredIntro := make([]string, 0, len(se.Introduced))
	for _, s := range se.Introduced {
		if s == "0" {
			hasIntroZero = true
		} else {
			filteredIntro = append(filteredIntro, s)
		}
	}

	introduced := r.parseHashes(ctx, filteredIntro)

	if hasIntroZero {
		// Seed ancestor-root lookup with both allFixes and lastAffected itself, because a leaf
		// last_affected commit (such as an off-branch release tag) has 0 children in allFixes.
		if len(allFixes) > 0 || len(lastAffected) > 0 {
			targets := make([]int, 0, len(allFixes)+len(lastAffected))
			targets = append(targets, allFixes...)
			targets = append(targets, lastAffected...)
			introduced = append(introduced, r.findAncestorRoots(targets)...)
		} else {
			// If there are no fixes or last_affected events, then introduced=0 means all root commits
			introduced = append(introduced, r.rootCommits...)
		}
	}

	var cherrypickedIntroHashes []string
	if opts.CherrypickIntroduced {
		newIntro := r.expandByCherrypick(introduced)
		cherrypickedIntroHashes = r.hexHashes(newIntro)
		introduced = append(introduced, newIntro...)
	}

	// Run tag spur resolution after cherry-pick expansion so synthetic fork anchors
	// are never cherry-pick expanded or reported as cherry-picked events.
	// Range validation lives in parseAffectedWalkOptions; default 0 here for direct Go callers.
	maxSpurLength := opts.ResolveTagSpurMaxLength
	if maxSpurLength == 0 {
		maxSpurLength = defaultResolveTagSpurMaxLength
	}
	// Resolve introduced before fixed/last_affected so continuation fixes skip any commit
	// that would collide with an INTRODUCED commit (e.g. an adjacent regression range).
	if opts.ResolveTagSpurIntroduced {
		extraIntro := r.resolveTagSpurIntroduced(introduced, allFixes, lastAffected, maxSpurLength)
		if len(extraIntro) > 0 {
			logger.DebugContext(ctx, "Resolved introduced tag spurs", slog.Any("extraIntro", r.hexHashes(extraIntro)), slog.Int("maxSpurLength", maxSpurLength))
			introduced = append(introduced, extraIntro...)
		}
	}
	if opts.ResolveTagSpurFixed {
		extraFixes := r.resolveTagSpurContinuations(fixed, introduced, maxSpurLength)
		if len(extraFixes) > 0 {
			logger.DebugContext(ctx, "Resolved fixed tag spurs", slog.Any("extraFixes", r.hexHashes(extraFixes)), slog.Int("maxSpurLength", maxSpurLength))
			allFixes = append(allFixes, extraFixes...)
		}
	}
	if opts.ResolveTagSpurLastAffected {
		extraFixes := r.resolveTagSpurContinuations(lastAffected, introduced, maxSpurLength)
		if len(extraFixes) > 0 {
			logger.DebugContext(ctx, "Resolved last_affected tag spurs", slog.Any("extraFixes", r.hexHashes(extraFixes)), slog.Int("maxSpurLength", maxSpurLength))
			allFixes = append(allFixes, extraFixes...)
		}
	}

	return resolvedEvents{
		introduced: introduced,
		allFixes:   allFixes,
		cherrypicked: cherrypickedHashes{
			Introduced: cherrypickedIntroHashes,
			Fixed:      cherrypickedFixedHashes,
		},
	}
}

// Affected returns a list of commits that are affected by the given introduced, fixed and last_affected events.
// It also returns two slices of hex hashes for newly identified cherry-picked introduced and fixed commits.
// A commit is affected when: from at least one introduced that is an ancestor of the commit, there is no path between them that passes through a fix.
// A fix can either be a fixed commit, or the children of a lastAffected commit.
func (r *Repository) Affected(ctx context.Context, se *SeparatedEvents, opts AffectedWalkOptions) ([]*Commit, cherrypickedHashes) {
	logger.DebugContext(ctx, "Starting affected commits (all branches) walking")
	start := time.Now()

	resEvents := r.resolveEvents(ctx, se, opts)
	introduced, allFixes := resEvents.introduced, resEvents.allFixes

	logger.DebugContext(ctx, "Resolved affected commit events to walk", slog.Any("introduced", introduced), slog.Any("allFixes", allFixes))

	fixedMap := make([]bool, len(r.commits))
	for _, idx := range allFixes {
		fixedMap[idx] = true
	}

	// The graph traversal
	// affectedMap deduplicates the affected commits from the graph walk from each introduced commit
	affectedMap := make([]bool, len(r.commits))

	// Preallocating the big slices, they will be cleared inside the per-intro graph walking
	queue := make([]int, 0, len(r.commits))
	affectedFromIntro := make([]bool, len(r.commits))
	updatedIdx := make([]int, 0, len(r.commits))
	unaffectable := make([]bool, len(r.commits))
	visited := make([]bool, len(r.commits))

	// Walk each introduced commit and find its affected commit
	for _, introIdx := range introduced {
		// BFS from intro
		queue = append(queue, introIdx)
		clear(affectedFromIntro)
		clear(updatedIdx)
		clear(unaffectable)
		clear(visited)

		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]

			if visited[curr] {
				continue
			}
			visited[curr] = true

			// Descendant of a fixed commit
			if unaffectable[curr] {
				continue
			}

			// If we hit a fixed commit, its entire tree is treated as unaffectable
			// as any downstream commit can go through this fixed commit to become unaffected
			if fixedMap[curr] {
				unaffectable[curr] = true
				// Inline DFS from current (fixed) node to make all descendants as unaffected / unaffectable
				// 1. If a previous path added the descendant to affected list, remove it
				// 2. Add to the unaffectable set to block future paths
				stack := []int{curr}
				for len(stack) > 0 {
					unaffected := stack[len(stack)-1]
					stack = stack[:len(stack)-1]

					// Remove from affected list if it was reached via a previous non-fixed path.
					affectedFromIntro[unaffected] = false

					if unaffected < len(r.commitGraph) {
						for _, childIdx := range r.commitGraph[unaffected] {
							// Continue down the path if the child isn't already blocked.
							if !unaffectable[childIdx] {
								unaffectable[childIdx] = true
								stack = append(stack, childIdx)
							}
						}
					}
				}

				continue
			}

			// Otherwise, add to the intro-specific affected list and continue
			affectedFromIntro[curr] = true
			updatedIdx = append(updatedIdx, curr)
			if curr < len(r.commitGraph) {
				queue = append(queue, r.commitGraph[curr]...)
			}
		}

		// Add the final affected list of this introduced commit to the global set
		// We only look at the index that are updated in this loop
		for _, commitIdx := range updatedIdx {
			if affectedFromIntro[commitIdx] {
				affectedMap[commitIdx] = true
			}
		}
	}

	// Return the affected commit details
	affectedCommits := make([]*Commit, 0)
	for idx, affected := range affectedMap {
		if affected {
			affectedCommits = append(affectedCommits, r.commits[idx])
		}
	}

	logger.DebugContext(ctx, "Affected commits (all branches) walking completed", slog.Duration("duration", time.Since(start)), slog.Int("commit_count", len(affectedCommits)))

	return affectedCommits, resEvents.cherrypicked
}

// walkRevFirstParent walks backward from fixed/limit commits (exclusive) and lastAffected commits (inclusive) following the first parent until it hits an introduced commit.
// If a path does not encounter an introduced, or if it encounters a fix boundary before hitting an introduced commit, it is discarded.
// Returns a list of affected commits.
func (r *Repository) walkRevFirstParent(introduced, fixed, lastAffected []int) []*Commit {
	introMap := make([]bool, len(r.commits))
	for _, idx := range introduced {
		introMap[idx] = true
	}

	fixBoundMap := make([]bool, len(r.commits))
	walkFrom := make([]int, 0, len(fixed)+len(lastAffected))

	// Fixed and Limit commits are the fix boundaries
	// Start walk from the parent of fixed/limit commits
	for _, idx := range fixed {
		fixBoundMap[idx] = true
		if commit := r.commits[idx]; len(commit.Parents) > 0 {
			walkFrom = append(walkFrom, commit.Parents[0])
		}
	}
	// Children of lastAffected commits are fix boundaries
	// Start walk from lastAffected commits
	for _, idx := range lastAffected {
		walkFrom = append(walkFrom, idx)
		if idx < len(r.commitGraph) {
			for _, childIdx := range r.commitGraph[idx] {
				fixBoundMap[childIdx] = true
			}
		}
	}

	affectedMap := make([]bool, len(r.commits))
	var affectedPath []int

	// DFS to walk from walkFrom to introduced (follow first parent)
	for _, fromIdx := range walkFrom {
		if fixBoundMap[fromIdx] {
			continue
		}
		stack := []int{fromIdx}
		affectedPath = affectedPath[:0]
		pathValid := false

		for len(stack) > 0 {
			curr := stack[len(stack)-1]
			stack = stack[:len(stack)-1]

			affectedPath = append(affectedPath, curr)

			// Stop traversal and keep affectedPath when:
			// 1. commit is introduced -> this path is a full path from walkFrom to introduced
			// 2. commit is already marked as affected -> this partial path is guaranteed to hit an introduced commit from curr
			if introMap[curr] || affectedMap[curr] {
				pathValid = true
				break
			}

			currCommit := r.commits[curr]
			// In git merge, first parent is the HEAD commit at the time of merge (on the branch that gets merged into).
			// Stop traversal and don't treat path as valid if the parent hits a fix boundary.
			if len(currCommit.Parents) > 0 && !fixBoundMap[currCommit.Parents[0]] {
				stack = append(stack, currCommit.Parents[0])
			}
		}

		if pathValid {
			for _, idx := range affectedPath {
				affectedMap[idx] = true
			}
		}
	}

	var affectedCommits []*Commit
	for idx, isAffected := range affectedMap {
		if isAffected {
			affectedCommits = append(affectedCommits, r.commits[idx])
		}
	}

	return affectedCommits
}

// Limit walks and returns the commits that are strictly between introduced (inclusive) and limit (exclusive).
// It also returns two slices of hex hashes for newly identified cherry-picked introduced and limit commits.
func (r *Repository) Limit(ctx context.Context, se *SeparatedEvents, cherrypickIntro, cherrypickLimit bool) ([]*Commit, cherrypickedHashes) {
	logger.DebugContext(ctx, "Starting limit walking")
	start := time.Now()

	introduced := r.parseHashes(ctx, se.Introduced)
	limit := r.parseHashes(ctx, se.Limit)

	var cherrypickedIntroHashes []string
	var cherrypickedLimitHashes []string

	if cherrypickIntro {
		newIntro := r.expandByCherrypick(introduced)
		cherrypickedIntroHashes = r.hexHashes(newIntro)
		introduced = append(introduced, newIntro...)
	}
	if cherrypickLimit {
		newLimit := r.expandByCherrypick(limit)
		cherrypickedLimitHashes = r.hexHashes(newLimit)
		limit = append(limit, newLimit...)
	}
	logger.DebugContext(ctx, "Resolved affected commit events to walk", slog.Any("introduced", introduced), slog.Any("limit", limit))

	affectedCommits := r.walkRevFirstParent(introduced, limit, nil)
	logger.DebugContext(ctx, "Limit walking completed", slog.Duration("duration", time.Since(start)), slog.Int("commit_count", len(affectedCommits)))

	return affectedCommits, cherrypickedHashes{
		Introduced: cherrypickedIntroHashes,
		Limit:      cherrypickedLimitHashes,
	}
}

// AffectedSingleBranch finds affected commits by walking backward from fixed and lastAffected commits to introduced commit following the first parent.
func (r *Repository) AffectedSingleBranch(ctx context.Context, se *SeparatedEvents) []*Commit {
	logger.DebugContext(ctx, "Starting affected commits (single branch) walking")
	start := time.Now()

	introduced := r.parseHashes(ctx, se.Introduced)
	fixed := r.parseHashes(ctx, se.Fixed)
	lastAffected := r.parseHashes(ctx, se.LastAffected)
	logger.DebugContext(ctx, "Resolved affected commit events to walk", slog.Any("introduced", introduced), slog.Any("fixed", fixed), slog.Any("lastAffected", lastAffected))

	affectedCommits := r.walkRevFirstParent(introduced, fixed, lastAffected)
	logger.DebugContext(ctx, "Affected commits (single branch) walking completed", slog.Duration("duration", time.Since(start)), slog.Int("commit_count", len(affectedCommits)))

	return affectedCommits
}

// runAndParseTags runs input command (git ls-remote or show-ref) and parses tags from stdout into repository structure
func (r *Repository) runAndParseTags(ctx context.Context, cmd *exec.Cmd) (map[string]SHA1, error) {
	logger.DebugContext(ctx, "Running git cmd and parsing tags", slog.String("cmd", cmd.String()))
	var stderr strings.Builder
	cmd.Stderr = &stderr

	stdout, errPipe := cmd.StdoutPipe()
	if errPipe != nil {
		return nil, errPipe
	}

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	scanner := bufio.NewScanner(stdout)
	tagsMap := make(map[string]SHA1)
	peeled := make(map[string]struct{}) // Tracks tags that have been peeled (i.e. the associated hash is a commit object hash)

	for scanner.Scan() {
		// Both git ls-remote and show-ref return in the format:
		// "<hash> <ref/tags/tag-name>\n"
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}

		hashHex := fields[0]
		refRaw := fields[1]

		// This shouldn't happen with the --tags flag, but we will skip any non-tag refs just in case
		if !strings.HasPrefix(refRaw, "refs/tags/") {
			continue
		}

		tag := strings.TrimPrefix(refRaw, "refs/tags/")

		hashBytes, err := hex.DecodeString(hashHex)
		if err != nil || len(hashBytes) != 20 {
			// We don't expect invalid hashes from git binary, this is a safeguard for the SHA1 type conversion below
			continue
		}

		// In Git, annotated tags produce two references when listed:
		// 1) The tag object reference: "<tag_object_hash> refs/tags/<name>"
		// 2) The peeled ref:           "<commit_hash> refs/tags/<name>^{}"
		//
		// We always want to map the tag to the underlying commit hash, so:
		// - If a peeled entry ("<name>^{}") is encountered, we strip "^{}", store the commit hash, and mark it in the peeled set.
		// - If an unpeeled entry ("<name>") is encountered, we only store it if it has not already been peeled.
		if cleanTag, isPeeled := strings.CutSuffix(tag, "^{}"); isPeeled {
			if len(cleanTag) > 0 {
				tagsMap[cleanTag] = SHA1(hashBytes)
				peeled[cleanTag] = struct{}{}
			}
		} else {
			if _, ok := peeled[tag]; !ok {
				tagsMap[tag] = SHA1(hashBytes)
			}
		}
	}

	if err := cmd.Wait(); err != nil {
		// git show-ref returns with exit code 1 if there is no tags (ls-remote return 0)
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			logger.DebugContext(ctx, "No tags found (git show-ref exit code 1)")
			// We don't consider this an error and can just return the empty tagsMap
			return tagsMap, nil
		}

		return nil, fmt.Errorf("%w: %s", err, stderr.String())
	}

	logger.DebugContext(ctx, "Finished parsing tags", slog.Int("tags_count", len(tagsMap)))

	return tagsMap, nil
}

// GetLocalTags uses git show-ref to get tags from local git directory
func (r *Repository) GetLocalTags(ctx context.Context) (map[string]SHA1, error) {
	repoLock := GetRepoLock(r.URL)
	repoLock.RLock()
	defer repoLock.RUnlock()

	cmd := prepareCmd(ctx, r.repoPath, nil, "git", "show-ref", "--tags", "--dereference")

	return r.runAndParseTags(ctx, cmd)
}

// GetRemoteTags uses git ls-remote to get tags from remote git repository
func (r *Repository) GetRemoteTags(ctx context.Context) (map[string]SHA1, error) {
	cmd := prepareCmd(ctx, "", gitNetworkEnv(), "git", "ls-remote", "--tags", "--quiet", "--", r.URL)

	return r.runAndParseTags(ctx, cmd)
}

// FileChange represents change in a file between two git commits
type FileChange struct {
	From string
	To   string
}

// DefaultMaxCommitPatchBytes is the default maximum size (5 MB) allowed for an individual commit's unified patch diff.
// If a commit's patch exceeds this size, the patch is truncated to prevent excessive memory consumption.
const DefaultMaxCommitPatchBytes = 5 * 1024 * 1024

// CommitDiff represents a commit and its changes on a repository.
type CommitDiff struct {
	Commit         string
	Timestamp      time.Time
	Message        string
	Patch          string
	FilesChanged   []*FileChange
	PatchTruncated bool
}

// resolveCommit resolves a branch or (abbreviated) commit SHA to its raw 20-byte SHA-1.
func (r *Repository) resolveCommit(ctx context.Context, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", errors.New("ref cannot be empty")
	}
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("invalid ref %q: cannot start with '-'", ref)
	}
	out, err := runCmd(ctx, r.repoPath, nil, "git", "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("failed to run git rev-parse on %q: %w", ref, err)
	}

	return strings.TrimSpace(string(out)), nil
}

// ListFileDiffs lists the files that changed between lastSyncCommit and targetBranch's latest commit.
func (r *Repository) ListFileDiffs(ctx context.Context, lastSyncCommit, targetBranch string) (string, []*FileChange, error) {
	repoLock := GetRepoLock(r.URL)
	repoLock.RLock()
	defer repoLock.RUnlock()

	logger.DebugContext(ctx, "Starting file diff calculation", slog.String("last_synced_commit", lastSyncCommit), slog.String("branch", targetBranch))
	start := time.Now()

	ref := strings.TrimSpace(targetBranch)
	if ref == "" {
		// Defaults to the default branch of the repository
		ref = "origin/HEAD"
	} else if !strings.HasPrefix(ref, "origin/") && !strings.HasPrefix(ref, "refs/") {
		// For remote repositories, branch references are usually under refs/remotes/origin/<branch>.
		// But git revisions resolves by matching refs/heads/<refname>, refs/remotes/<refname>, etc.
		ref = "origin/" + ref
	}

	latestCommit, err := r.resolveCommit(ctx, ref)
	if err != nil {
		// If ref didn't resolve (e.g. in local test repos, tags, or full SHAs), try resolving ref directly
		var errDirect error
		latestCommit, errDirect = r.resolveCommit(ctx, strings.TrimSpace(targetBranch))
		if errDirect != nil {
			return "", nil, fmt.Errorf("failed to resolve target ref %q: %w", targetBranch, err)
		}
	}

	fromCommit := lastSyncCommit
	if fromCommit == "" {
		// If lastSyncCommit is empty, diff against empty tree object.
		fromCommit = emptyTreeSHA1
	} else {
		resolved, err := r.resolveCommit(ctx, fromCommit)
		if err != nil {
			return "", nil, fmt.Errorf("last_synced_commit %q not found or invalid: %w", fromCommit, err)
		}
		fromCommit = resolved
	}

	// `git diff-tree -r --find-renames --no-commit-id --name-status <fromCommit> <latestCommit>`
	// -r: recursive
	// --find-renames: detect renames
	// --no-commit-id: don't print the commit id on a separate line
	// --name-status: only show status (A|C|D|M|R|T|U|X|B) and the file path(s)
	cmd := prepareCmd(ctx, r.repoPath, nil, "git", "diff-tree", "-r", "--find-renames", "--no-commit-id", "--name-status", fromCommit, latestCommit)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", nil, fmt.Errorf("git diff-tree failed: %w, output: %s", err, out)
	}

	diffs := parseDiffTree(ctx, out)

	logger.DebugContext(ctx, "File diff calculation completed", slog.Int("changes_count", len(diffs)), slog.Duration("duration", time.Since(start)))

	return latestCommit, diffs, nil
}

// parseDiffTree parses the output of git diff-tree into list of FileChange.
func parseDiffTree(ctx context.Context, output []byte) []*FileChange {
	lines := strings.Split(string(output), "\n")
	changes := make([]*FileChange, 0, len(lines))

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		change, err := parseNameStatusLine(line)
		if err != nil {
			logger.WarnContext(ctx, "Failed to parse diff-tree line", slog.String("line", line), slog.Any("error", err))
			continue
		}
		changes = append(changes, change)
	}

	return changes
}

// parseNameStatusLine parses a single tab-delimited line of git diff-tree --name-status output.
// Format is: <status>\t<path> OR <status>\t<old-path>\t<new-path>
func parseNameStatusLine(line string) (*FileChange, error) {
	fields := strings.Split(line, "\t")
	if len(fields) < 2 || len(fields[0]) == 0 {
		return nil, fmt.Errorf("invalid diff-tree line: %q", line)
	}

	/**
	Reference: https://git-scm.com/docs/diff-format
	Possible status letters are:
	A: addition of a file
	C: copy of a file into a new one
	D: deletion of a file
	M: modification of the contents or mode of a file
	R: renaming of a file
	T: change in the type of the file (regular file, symbolic link or submodule)
	U: file is unmerged (you must complete the merge before it can be committed)
	X: "unknown" change type (most probably a bug, please report it)
	(B is not a status in the actual output despite it being referenced in the --diff-filter option)

	Status letters C and R are always followed by a score (denoting the percentage of similarity between the source and target of the move or copy).
	Status letter M may be followed by a score (denoting the percentage of dissimilarity) for file rewrites.
	**/
	statusLetter := fields[0][0] // We only want the first char of the status

	switch statusLetter {
	case 'A':
		return &FileChange{From: "", To: cleanPath(fields[1])}, nil
	case 'C':
		if len(fields) < 3 {
			return nil, fmt.Errorf("copy missing dst path: %q", line)
		}

		return &FileChange{From: "", To: cleanPath(fields[2])}, nil
	case 'D':
		return &FileChange{From: cleanPath(fields[1]), To: ""}, nil
	case 'M', 'T':
		path := cleanPath(fields[1])
		return &FileChange{From: path, To: path}, nil
	case 'R':
		if len(fields) < 3 {
			return nil, fmt.Errorf("rename missing dst path: %q", line)
		}

		return &FileChange{From: cleanPath(fields[1]), To: cleanPath(fields[2])}, nil
	default:
		// "U" and "X" are not expected, return with error message
		return nil, fmt.Errorf("unknown diff status %q: %q", statusLetter, line)
	}
}

// cleanPath unquotes and un-escape paths that Git determines as "unusual"
func cleanPath(p string) string {
	p = strings.TrimSpace(p)
	// strconv.Unquote conveniently handles everything:
	// 1. Remove leading / trailing double quotes
	// 2. Unescape C-style backslash escapes (\n, \t, \\, \", \', etc.)
	// 3. Unescape bytes >= 0x80 to UTF-8 (handles emojis and special chars)
	if unquoted, err := strconv.Unquote(p); err == nil {
		return unquoted
	}

	return p
}

// GetFileContent retrieves the raw bytes of a file at a specific commit using git cat-file.
func (r *Repository) GetFileContent(ctx context.Context, ref, path string) ([]byte, error) {
	repoLock := GetRepoLock(r.URL)
	repoLock.RLock()
	defer repoLock.RUnlock()

	path = cleanPath(path)

	// Resolve ref (branch / (abbreviated) commit hash) to full commit hash
	commit, err := r.resolveCommit(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("commit %q not found or invalid: %w", ref, err)
	}

	cmd := prepareCmd(ctx, r.repoPath, nil, "git", "cat-file", "blob", commit+":"+path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("git cat-file failed for %s:%s: %w, output: %s", commit, path, err, out)
	}

	return out, nil
}

// ListCommits returns commits on targetBranch since lastSyncedCommit (or the lastSyncedTime timestamp).
// Optional includePaths and excludePaths to apply Git pathspec filtering.
func (r *Repository) ListCommits(ctx context.Context, targetBranch, lastSyncedCommit string, lastSyncedTime time.Time, newestFirst bool, includePaths, excludePaths []string) (string, string, []*CommitDiff, error) {
	repoLock := GetRepoLock(r.URL)
	repoLock.RLock()
	defer repoLock.RUnlock()

	logger.DebugContext(ctx, "Starting commits listing",
		slog.String("target_branch", targetBranch),
		slog.String("last_synced_commit", lastSyncedCommit),
		slog.Time("last_synced_time", lastSyncedTime),
		slog.Bool("newest_first", newestFirst),
		slog.Any("include_paths", includePaths),
		slog.Any("exclude_paths", excludePaths),
	)
	start := time.Now()

	// Step 1: Resolve the target branch name and HEAD commit SHA.
	var ref string
	var resolvedBranch string
	if targetBranch == "" {
		// If targetBranch is empty, default to origin/HEAD, but still need to find the actual branch name
		ref = "origin/HEAD"
		if out, err := runCmd(ctx, r.repoPath, nil, "git", "symbolic-ref", "--short", "refs/remotes/origin/HEAD"); err == nil {
			resolvedBranch = strings.TrimPrefix(strings.TrimSpace(string(out)), "origin/")
		}
	} else {
		resolvedBranch = targetBranch
		if strings.HasPrefix(targetBranch, "origin/") {
			ref = targetBranch
		} else {
			ref = "origin/" + targetBranch
		}
	}

	toCommit, err := r.resolveCommit(ctx, ref)
	if err != nil {
		// Fallback for local test fixtures without origin/
		toCommit, err = r.resolveCommit(ctx, targetBranch)
		if err != nil {
			return "", "", nil, fmt.Errorf("failed to resolve target branch %q: %w", targetBranch, err)
		}
	}

	// Step 2: Validate lastSyncedCommit
	var fromCommit string
	if lastSyncedCommit != "" {
		if lastSyncedCommit == toCommit {
			// No new commits exist, return early.
			return resolvedBranch, toCommit, []*CommitDiff{}, nil
		}
		// Resolve lastSyncedCommit to a verified SHA before passing to git merge-base.
		resolvedFrom, err := r.resolveCommit(ctx, lastSyncedCommit)
		if err == nil {
			// Validates last synced commit is an ancestor of the target HEAD commit
			_, err = runCmd(ctx, r.repoPath, nil, "git", "merge-base", "--is-ancestor", resolvedFrom, toCommit)
		}
		if err == nil {
			fromCommit = resolvedFrom
		} else {
			// Fall back to last sync time
			if lastSyncedTime.IsZero() {
				return "", "", nil, fmt.Errorf("last_synced_commit %s is not an ancestor of HEAD commit %s and last_synced_time is not provided", lastSyncedCommit, toCommit)
			}
			logger.WarnContext(ctx, "last_synced_commit is not an ancestor of HEAD, falling back to last_synced_time",
				slog.String("last_synced_commit", lastSyncedCommit),
				slog.Time("last_synced_time", lastSyncedTime),
			)
		}
	}

	// Step 3: Execute `git log` to extract commit metadata, file status changes, and code diffs.
	// Command syntax:
	// `git log [--since=<time>] --format=%x1e---COMMIT-METADATA---%n%H%n%ct%n%B%x00---COMMIT-DIFF---%n --raw -p -M --no-color [--reverse] <range> -- <pathspecs...>`
	// Flags breakdown:
	// --format: see comment for const gitLogCommitDiffsFormat for details
	// --raw: output status and file paths (A|C|D|M|R|T) for parsing via parseNameStatusLine
	// -p: output unified diff patch for each commit
	// -M: detect renames and copies
	// --no-color: plain-text diffs without ANSI escape codes
	// --reverse: return commits in chronological order (oldest to newest) when newest_first is false
	// TODO: Depending on the actual needs we might want to use one of the --diff-merges options, but let's not over-complicate things for now
	args := []string{
		"log",
		"--format=" + gitLogCommitDiffsFormat,
		"--raw",
		"-p",
		"-M",
		"--no-color",
	}

	if !newestFirst {
		args = append(args, "--reverse")
	}

	if fromCommit != "" {
		args = append(args, fromCommit+".."+toCommit)
	} else {
		// Only add --since filter if revision range is not available
		if !lastSyncedTime.IsZero() {
			args = append(args, "--since="+lastSyncedTime.Format(time.RFC3339))
		}
		args = append(args, toCommit)
	}

	// End of flags
	args = append(args, "--")

	for _, inc := range includePaths {
		inc = strings.TrimSpace(inc)
		if inc != "" {
			args = append(args, inc)
		}
	}

	for _, exc := range excludePaths {
		exc = strings.TrimSpace(exc)
		if exc != "" {
			if strings.HasPrefix(exc, ":(exclude)") || strings.HasPrefix(exc, ":!") {
				args = append(args, exc)
			} else {
				args = append(args, ":(exclude)"+exc)
			}
		}
	}

	// Temp outFile for git log output
	tmpFile, err := os.CreateTemp(r.repoPath, "git-log-diffs-*.out")
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to create temp file: %w", err)
	}
	defer os.Remove(tmpFile.Name())
	// Safeguard for early returns / context cancellation
	defer tmpFile.Close()

	cmd := prepareCmd(ctx, r.repoPath, nil, "git", args...)
	cmd.Stdout = tmpFile
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			logger.DebugContext(ctx, "Command cancelled", slog.String("cmd", "git log"), slog.Any("err", ctx.Err()))

			return "", "", nil, fmt.Errorf("command git log cancelled: %w", ctx.Err())
		}

		return "", "", nil, fmt.Errorf("git log failed: %w, stderr: %s", err, stderr.String())
	}
	_ = tmpFile.Close()

	// Read git log output from temp file
	out, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to read temp git log file: %w", err)
	}

	// Parse git log output into structured CommitDiff objects
	commits := parseCommitsLog(ctx, out, DefaultMaxCommitPatchBytes)

	logger.DebugContext(ctx, "Commits listing completed",
		slog.Int("commits_count", len(commits)),
		slog.Duration("duration", time.Since(start)),
	)

	return resolvedBranch, toCommit, commits, nil
}

// parseCommitsLog parses git log output into a slice of CommitDiff.
func parseCommitsLog(ctx context.Context, output []byte, maxPatchBytes int) []*CommitDiff {
	if maxPatchBytes <= 0 {
		maxPatchBytes = DefaultMaxCommitPatchBytes
	}

	records := bytes.Split(output, []byte(commitMetadataMarker))
	commits := make([]*CommitDiff, 0, len(records))

	for _, r := range records {
		if len(bytes.TrimSpace(r)) == 0 {
			continue
		}

		parts := bytes.SplitN(r, []byte(commitDiffMarker), 2)
		if len(parts) < 2 {
			logger.WarnContext(ctx, "Malformed commit record in git log output")
			continue
		}

		commit, err := parseCommitMetadata(parts[0])
		if err != nil {
			logger.WarnContext(ctx, "Malformed commit metadata in git log output", slog.Any("error", err))
			continue
		}

		commit.FilesChanged, commit.Patch, commit.PatchTruncated = parseCommitDiff(parts[1], maxPatchBytes)
		commits = append(commits, commit)
	}

	return commits
}

// parseCommitMetadata parses the metadata block (SHA, timestamp, commit message body).
func parseCommitMetadata(meta []byte) (*CommitDiff, error) {
	meta = bytes.TrimSpace(meta)
	// Separated by \n into 3 parts: [0] = Commit SHA, [1] = Commit Timestamp, [2] = Commit message (if exists).
	metaLines := bytes.SplitN(meta, []byte("\n"), 3)
	if len(metaLines) < 2 {
		return nil, fmt.Errorf("expected at least hash and timestamp lines, got %d lines", len(metaLines))
	}

	hash := string(metaLines[0])
	timestampSec, err := strconv.ParseInt(string(metaLines[1]), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid timestamp %q: %w", string(metaLines[1]), err)
	}

	// Commit message is the rest of the metadata section
	var msg string
	if len(metaLines) == 3 {
		msg = strings.TrimSpace(strings.ToValidUTF8(string(metaLines[2]), ""))
	}

	return &CommitDiff{
		Commit:    hash,
		Timestamp: time.Unix(timestampSec, 0).UTC(),
		Message:   msg,
	}, nil
}

// parseCommitDiff parses raw file status entries and unified diff patch.
func parseCommitDiff(diffContent []byte, maxPatchBytes int) ([]*FileChange, string, bool) {
	diffContent = bytes.TrimSpace(diffContent)
	var filesChanged []*FileChange
	var patch string
	var patchTruncated bool

	pos := 0
	for pos < len(diffContent) {
		nextNL := bytes.IndexByte(diffContent[pos:], '\n')
		var line []byte
		lineStart := pos

		if nextNL == -1 {
			line = diffContent[pos:]
			pos = len(diffContent)
		} else {
			line = diffContent[pos : pos+nextNL]
			pos += nextNL + 1
		}

		if bytes.HasPrefix(line, []byte(":")) {
			// Section 1: Raw file diff (1 per line)
			change, err := parseRawDiffLine(strings.ToValidUTF8(strings.TrimSpace(string(line)), ""))
			if err != nil {
				continue
			}
			filesChanged = append(filesChanged, change)
		} else if bytes.HasPrefix(line, []byte("diff --")) {
			// Section 2: First line of unified diff patch reached.
			// Everything from lineStart to the end of diffContent belongs to the patch.
			patchBytes := diffContent[lineStart:]
			if len(patchBytes) > maxPatchBytes {
				patch = strings.ToValidUTF8(string(patchBytes[:maxPatchBytes]), "")
				patch += fmt.Sprintf("\n\n[Diff truncated: exceeded max patch size of %d bytes]", maxPatchBytes)
				patchTruncated = true
			} else {
				patch = strings.TrimSpace(strings.ToValidUTF8(string(patchBytes), ""))
			}

			break
		}
	}

	return filesChanged, patch, patchTruncated
}

// parseRawDiffLine parses a single raw diff line from git log --raw:
// Format: 	:<src-mode> <dst-mode> <src-sha> <dst-sha> <status>\t<path>[\t<dst-path>]
// Example: :100644 100644 5be4a4a 0000000 R86 file1 file3
// Ref: https://git-scm.com/docs/git-diff#_raw_output_format
// We are only interested in the last part <status>\t<path>[\t<dst-path>] which is always the last field when separated by space
func parseRawDiffLine(line string) (*FileChange, error) {
	fields := strings.SplitN(line, " ", 5)
	if len(fields) < 5 {
		return nil, fmt.Errorf("invalid raw diff line format: %q", line)
	}

	return parseNameStatusLine(fields[4])
}
