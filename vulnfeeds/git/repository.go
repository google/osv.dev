// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package git implements utility routines for operating on remote Git repositories and metadata.
package git

import (
	"container/list"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/google/osv.dev/vulnfeeds/utility/logger"
	"github.com/redis/go-redis/v9"
	"github.com/sethvargo/go-retry"
)

const (
	peeledSuffix                   = "^{}"
	defaultL1MaxTagEntries         = 4096
	canonicalLinkRateLimitErrorTTL = 5 * time.Minute
)

// Match the likes of "org.apache.sling.i18n-2.0.2" as seen in github.com/apache/sling-org-apache-sling-i18n.
var javaPackageRegex = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]+)+[a-z0-9_])-(.*)$`)

var ErrRateLimit = errors.New("rate limit exceeded")

// IsRateLimit checks if the error represents an HTTP 429 Rate Limit / Too Many Requests error
// or a transient server error (5xx).
func IsRateLimit(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrRateLimit) {
		return true
	}

	if gitterErr, ok := errors.AsType[*GitterError](err); ok {
		if gitterErr.StatusCode == http.StatusTooManyRequests || (gitterErr.StatusCode >= 500 && gitterErr.StatusCode < 600) {
			return true
		}
	}

	errStr := err.Error()

	return strings.Contains(errStr, "status code 429") ||
		strings.Contains(errStr, "status 429") ||
		strings.Contains(errStr, "Too Many Requests") ||
		strings.Contains(errStr, "rate limit") ||
		strings.Contains(errStr, "response: 429") ||
		strings.Contains(errStr, "code: 429") ||
		strings.Contains(errStr, "status: 429") ||
		strings.Contains(errStr, "HTTP 429") ||
		strings.Contains(errStr, "http: 429") ||
		strings.Contains(errStr, "status code 500") ||
		strings.Contains(errStr, "status code 502") ||
		strings.Contains(errStr, "status code 503") ||
		strings.Contains(errStr, "status code 504") ||
		strings.Contains(errStr, "status 500") ||
		strings.Contains(errStr, "status 502") ||
		strings.Contains(errStr, "status 503") ||
		strings.Contains(errStr, "status 504")
}

// A GitTag holds a Git tag and corresponding commit hash.
type Tag struct {
	Tag    string `json:"tag"`    // Git tag
	Commit string `json:"commit"` // Git commit hash
}

type Tags []Tag

func (t Tags) Len() int           { return len(t) }
func (t Tags) Less(i, j int) bool { return t[i].Tag < t[j].Tag }
func (t Tags) Swap(i, j int)      { t[i], t[j] = t[j], t[i] }

// NormalizedTag holds a normalized (as by NormalizeRepoTags) tag and corresponding commit hash.
type NormalizedTag struct {
	OriginalTag        string `json:"original_tag"`
	Commit             string `json:"commit"`
	MatchesVersionText bool   `json:"matches_version_text"`
}

// RepoTagsMap holds all of the tags (naturally occurring and normalized) for a Git repo.
type RepoTagsMap struct {
	Tag           map[string]Tag           `json:"tag"`            // The key is the original tag as seen on the repo.
	NormalizedTag map[string]NormalizedTag `json:"normalized_tag"` // The key is the normalized (as by NormalizeRepoTags) original tag.
}

// RepoTagsCache acts as a cache for RepoTags results, keyed on the repo's URL.
type RepoTagsCache interface {
	Get(repo string) (RepoTagsMap, bool)
	Set(repo string, tags RepoTagsMap)
	SetInvalid(repo string)
	SetInvalidWithTTL(repo string, ttl time.Duration)
	IsInvalid(repo string) bool
	SetCanonicalLink(repo string, canonicalLink string)
	GetCanonicalLink(repo string) (string, bool)
}

// canonicalLinkErrorCache is an optional in-process negative cache for failed
// FindCanonicalLink lookups so dead or rate-limited links are not repeatedly retried.
type canonicalLinkErrorCache interface {
	GetCanonicalLinkError(link string) error
	SetCanonicalLinkError(link string, err error, ttl time.Duration)
}

type canonicalLinkErrorEntry struct {
	err       error
	expiresAt time.Time
}

type invalidEntry struct {
	invalid   bool
	expiresAt time.Time
}

type InMemoryRepoTagsCache struct {
	sync.RWMutex

	m                   map[string]RepoTagsMap
	invalid             map[string]bool
	canonicalLink       map[string]string
	canonicalLinkErrors map[string]canonicalLinkErrorEntry
}

func (c *InMemoryRepoTagsCache) Get(repo string) (RepoTagsMap, bool) {
	c.RLock()
	defer c.RUnlock()
	if c.m == nil {
		return RepoTagsMap{}, false
	}
	tags, ok := c.m[repo]

	return tags, ok
}

func (c *InMemoryRepoTagsCache) Set(repo string, tags RepoTagsMap) {
	c.Lock()
	defer c.Unlock()
	if c.m == nil {
		c.m = make(map[string]RepoTagsMap)
	}
	c.m[repo] = tags
}

func (c *InMemoryRepoTagsCache) SetInvalid(repo string) {
	c.Lock()
	defer c.Unlock()
	if c.invalid == nil {
		c.invalid = make(map[string]bool)
	}
	c.invalid[repo] = true
}

func (c *InMemoryRepoTagsCache) SetInvalidWithTTL(repo string, _ time.Duration) {
	c.SetInvalid(repo)
}

func (c *InMemoryRepoTagsCache) IsInvalid(repo string) bool {
	c.RLock()
	defer c.RUnlock()
	if c.invalid == nil {
		return false
	}

	return c.invalid[repo]
}

func (c *InMemoryRepoTagsCache) SetCanonicalLink(repo string, canonicalLink string) {
	c.Lock()
	defer c.Unlock()
	if c.canonicalLink == nil {
		c.canonicalLink = make(map[string]string)
	}
	c.canonicalLink[repo] = canonicalLink
	delete(c.canonicalLinkErrors, repo)
}

func (c *InMemoryRepoTagsCache) GetCanonicalLink(repo string) (string, bool) {
	c.RLock()
	defer c.RUnlock()
	if c.canonicalLink == nil {
		return "", false
	}
	canonicalLink, ok := c.canonicalLink[repo]

	return canonicalLink, ok
}

func (c *InMemoryRepoTagsCache) GetCanonicalLinkError(link string) error {
	c.RLock()
	defer c.RUnlock()
	if c.canonicalLinkErrors == nil {
		return nil
	}
	entry, ok := c.canonicalLinkErrors[link]
	if !ok {
		return nil
	}
	if !entry.expiresAt.IsZero() && !time.Now().Before(entry.expiresAt) {
		return nil
	}

	return entry.err
}

func (c *InMemoryRepoTagsCache) SetCanonicalLinkError(link string, err error, ttl time.Duration) {
	c.Lock()
	defer c.Unlock()
	if c.canonicalLinkErrors == nil {
		c.canonicalLinkErrors = make(map[string]canonicalLinkErrorEntry)
	}
	var expiresAt time.Time
	if ttl > 0 {
		expiresAt = time.Now().Add(ttl)
	}
	c.canonicalLinkErrors[link] = canonicalLinkErrorEntry{
		err:       err,
		expiresAt: expiresAt,
	}
}

type RedisRepoTagsCache struct {
	redisClient *redis.Client
}

func (c *RedisRepoTagsCache) Get(repo string) (RepoTagsMap, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	key := "repo_tags:" + repo
	val, err := c.redisClient.Get(ctx, key).Result()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			logger.Warn("Redis Get failed", slog.String("key", key), slog.Any("error", err))
		}

		return RepoTagsMap{}, false
	}

	var tags RepoTagsMap
	if err := json.Unmarshal([]byte(val), &tags); err != nil {
		logger.Warn("Failed to unmarshal tags from Redis", slog.String("key", key), slog.Any("error", err))
		return RepoTagsMap{}, false
	}

	return tags, true
}

func (c *RedisRepoTagsCache) Set(repo string, tags RepoTagsMap) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	key := "repo_tags:" + repo
	val, err := json.Marshal(tags)
	if err != nil {
		logger.Warn("Failed to marshal tags for Redis", slog.String("key", key), slog.Any("error", err))
		return
	}

	ttl := randomTTL()
	if err := c.redisClient.Set(ctx, key, val, ttl).Err(); err != nil {
		logger.Warn("Redis Set failed", slog.String("key", key), slog.Any("error", err))
	}
}

func (c *RedisRepoTagsCache) SetInvalid(repo string) {
	c.SetInvalidWithTTL(repo, randomTTL())
}

func (c *RedisRepoTagsCache) SetInvalidWithTTL(repo string, ttl time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	key := "invalid_repo:" + repo
	if err := c.redisClient.Set(ctx, key, "true", ttl).Err(); err != nil {
		logger.Warn("Redis Set failed", slog.String("key", key), slog.Any("error", err))
	}
}

func (c *RedisRepoTagsCache) IsInvalid(repo string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	key := "invalid_repo:" + repo
	val, err := c.redisClient.Get(ctx, key).Result()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			logger.Warn("Redis Get failed", slog.String("key", key), slog.Any("error", err))
		}

		return false
	}

	return val == "true"
}

func (c *RedisRepoTagsCache) SetCanonicalLink(repo string, canonicalLink string) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	key := "canonical_link:" + repo
	ttl := randomTTL()
	if err := c.redisClient.Set(ctx, key, canonicalLink, ttl).Err(); err != nil {
		logger.Warn("Redis Set failed", slog.String("key", key), slog.Any("error", err))
	}
}

func (c *RedisRepoTagsCache) GetCanonicalLink(repo string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	key := "canonical_link:" + repo
	val, err := c.redisClient.Get(ctx, key).Result()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			logger.Warn("Redis Get failed", slog.String("key", key), slog.Any("error", err))
		}

		return "", false
	}

	return val, true
}

type tagLRUEntry struct {
	repo string
	tags RepoTagsMap
}

// LayeredRepoTagsCache adds a process-local in-memory L1 cache (with bounded LRU
// eviction for tag maps and positive/negative caching for invalid repo flags) in
// front of a backing RepoTagsCache such as RedisRepoTagsCache.
type LayeredRepoTagsCache struct {
	mu                  sync.Mutex
	backing             RepoTagsCache
	maxTagEntries       int
	tagEntries          map[string]*list.Element
	tagOrder            *list.List
	invalid             map[string]invalidEntry
	canonicalLink       map[string]string
	canonicalLinkErrors map[string]canonicalLinkErrorEntry
}

// NewLayeredRepoTagsCache wraps backing with an in-memory L1 cache.
// If maxTagEntries <= 0, defaultL1MaxTagEntries is used.
func NewLayeredRepoTagsCache(backing RepoTagsCache, maxTagEntries int) *LayeredRepoTagsCache {
	if maxTagEntries <= 0 {
		maxTagEntries = defaultL1MaxTagEntries
	}

	return &LayeredRepoTagsCache{
		backing:             backing,
		maxTagEntries:       maxTagEntries,
		tagEntries:          make(map[string]*list.Element),
		tagOrder:            list.New(),
		invalid:             make(map[string]invalidEntry),
		canonicalLink:       make(map[string]string),
		canonicalLinkErrors: make(map[string]canonicalLinkErrorEntry),
	}
}

func (c *LayeredRepoTagsCache) putTagLocked(repo string, tags RepoTagsMap) {
	if elem, ok := c.tagEntries[repo]; ok {
		elem.Value.(*tagLRUEntry).tags = tags
		c.tagOrder.MoveToFront(elem)

		return
	}
	elem := c.tagOrder.PushFront(&tagLRUEntry{repo: repo, tags: tags})
	c.tagEntries[repo] = elem
	for c.tagOrder.Len() > c.maxTagEntries {
		oldest := c.tagOrder.Back()
		if oldest == nil {
			break
		}
		c.tagOrder.Remove(oldest)
		delete(c.tagEntries, oldest.Value.(*tagLRUEntry).repo)
	}
}

func (c *LayeredRepoTagsCache) Get(repo string) (RepoTagsMap, bool) {
	c.mu.Lock()
	if elem, ok := c.tagEntries[repo]; ok {
		c.tagOrder.MoveToFront(elem)
		tags := elem.Value.(*tagLRUEntry).tags
		c.mu.Unlock()

		return tags, true
	}
	c.mu.Unlock()

	tags, ok := c.backing.Get(repo)
	if !ok {
		return RepoTagsMap{}, false
	}

	c.mu.Lock()
	c.putTagLocked(repo, tags)
	c.mu.Unlock()

	return tags, true
}

func (c *LayeredRepoTagsCache) Set(repo string, tags RepoTagsMap) {
	c.mu.Lock()
	c.putTagLocked(repo, tags)
	c.invalid[repo] = invalidEntry{invalid: false}
	c.mu.Unlock()

	c.backing.Set(repo, tags)
}

func (c *LayeredRepoTagsCache) SetInvalid(repo string) {
	c.mu.Lock()
	c.invalid[repo] = invalidEntry{invalid: true}
	c.mu.Unlock()

	c.backing.SetInvalid(repo)
}

func (c *LayeredRepoTagsCache) SetInvalidWithTTL(repo string, ttl time.Duration) {
	c.mu.Lock()
	var expiresAt time.Time
	if ttl > 0 {
		expiresAt = time.Now().Add(ttl)
	}
	c.invalid[repo] = invalidEntry{invalid: true, expiresAt: expiresAt}
	c.mu.Unlock()

	c.backing.SetInvalidWithTTL(repo, ttl)
}

func (c *LayeredRepoTagsCache) IsInvalid(repo string) bool {
	now := time.Now()
	c.mu.Lock()
	if entry, ok := c.invalid[repo]; ok {
		if entry.expiresAt.IsZero() || now.Before(entry.expiresAt) {
			c.mu.Unlock()
			return entry.invalid
		}
	}
	c.mu.Unlock()

	isInv := c.backing.IsInvalid(repo)

	c.mu.Lock()
	existing, exists := c.invalid[repo]
	expired := exists && !existing.expiresAt.IsZero() && !time.Now().Before(existing.expiresAt)
	if !exists || expired || (!existing.invalid && isInv) {
		c.invalid[repo] = invalidEntry{invalid: isInv}
	}
	c.mu.Unlock()

	return isInv
}

func (c *LayeredRepoTagsCache) SetCanonicalLink(repo string, canonicalLink string) {
	c.mu.Lock()
	c.canonicalLink[repo] = canonicalLink
	delete(c.canonicalLinkErrors, repo)
	c.mu.Unlock()

	c.backing.SetCanonicalLink(repo, canonicalLink)
}

func (c *LayeredRepoTagsCache) GetCanonicalLink(repo string) (string, bool) {
	c.mu.Lock()
	if canonicalLink, ok := c.canonicalLink[repo]; ok {
		c.mu.Unlock()
		return canonicalLink, true
	}
	c.mu.Unlock()

	canonicalLink, ok := c.backing.GetCanonicalLink(repo)
	if !ok {
		return "", false
	}

	c.mu.Lock()
	c.canonicalLink[repo] = canonicalLink
	delete(c.canonicalLinkErrors, repo)
	c.mu.Unlock()

	return canonicalLink, true
}

func (c *LayeredRepoTagsCache) GetCanonicalLinkError(link string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.canonicalLinkErrors[link]
	if !ok {
		return nil
	}
	if !entry.expiresAt.IsZero() && !time.Now().Before(entry.expiresAt) {
		delete(c.canonicalLinkErrors, link)
		return nil
	}

	return entry.err
}

func (c *LayeredRepoTagsCache) SetCanonicalLinkError(link string, err error, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var expiresAt time.Time
	if ttl > 0 {
		expiresAt = time.Now().Add(ttl)
	}
	c.canonicalLinkErrors[link] = canonicalLinkErrorEntry{
		err:       err,
		expiresAt: expiresAt,
	}
}

func NewRepoTagsCache() RepoTagsCache {
	redisHost := os.Getenv("REDISHOST")
	if redisHost != "" {
		redisPort := os.Getenv("REDISPORT")
		if redisPort == "" {
			redisPort = "6379"
		}
		client := redis.NewClient(&redis.Options{
			Addr:     fmt.Sprintf("%s:%s", redisHost, redisPort),
			Protocol: 2,
		})

		return NewLayeredRepoTagsCache(&RedisRepoTagsCache{
			redisClient: client,
		}, defaultL1MaxTagEntries)
	}

	return &InMemoryRepoTagsCache{
		m:             make(map[string]RepoTagsMap),
		invalid:       make(map[string]bool),
		canonicalLink: make(map[string]string),
	}
}

func randomTTL() time.Duration {
	// 1 week = 7 days = 168 hours
	// +- 1 day = +- 24 hours
	minHours := 144
	maxHours := 192
	//nolint:gosec
	r := rand.Intn(maxHours - minHours + 1)

	return time.Duration(minHours+r) * time.Hour
}

type GitterRef struct {
	Label string `json:"label"`
	Hash  string `json:"hash"` // base64-encoded bytes
}

type GitterTagsResponse struct {
	Tags []GitterRef `json:"tags"`
}

type GitterError struct {
	StatusCode int
	Body       string
}

func (e *GitterError) Error() string {
	return fmt.Sprintf("gitter request failed with status %d: %s", e.StatusCode, e.Body)
}

func gitterRepoRefs(repoURL string, httpClient *http.Client) ([]*plumbing.Reference, error) {
	gitterHost := os.Getenv("GITTER_HOST")
	if gitterHost == "" {
		return nil, errors.New("GITTER_HOST not set")
	}

	getTagsURL, err := url.JoinPath(gitterHost, "tags")
	if err != nil {
		return nil, fmt.Errorf("failed to join path: %w", err)
	}

	u, err := url.Parse(getTagsURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("url", repoURL)
	u.RawQuery = q.Encode()

	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read gitter response: %w", err)
	}

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		logger.Warn("Gitter request failed", slog.Int("status", resp.StatusCode), slog.String("body", string(bodyBytes)), slog.String("repo", repoURL))
		return nil, &GitterError{
			StatusCode: resp.StatusCode,
			Body:       string(bodyBytes),
		}
	}

	var tagsResp GitterTagsResponse
	if err := json.Unmarshal(bodyBytes, &tagsResp); err != nil {
		logger.Warn("Failed to decode Gitter response", slog.String("body", string(bodyBytes)), slog.String("repo", repoURL), slog.Any("error", err))
		return nil, fmt.Errorf("failed to decode gitter response: %w", err)
	}

	refs := make([]*plumbing.Reference, 0, len(tagsResp.Tags))
	for _, t := range tagsResp.Tags {
		decodedHash, err := base64.StdEncoding.DecodeString(t.Hash)
		if err != nil {
			logger.Warn("failed to decode base64 hash from gitter", slog.String("tag", t.Label), slog.String("hash", t.Hash))
			continue
		}
		name := plumbing.ReferenceName("refs/tags/" + t.Label)
		ref := plumbing.NewHashReference(name, plumbing.NewHash(hex.EncodeToString(decodedHash)))
		refs = append(refs, ref)
	}

	return refs, nil
}

// RemoteRepoRefsWithRetry will exponentially retry listing the peeled references of the repoURL up to retries times.
func RemoteRepoRefsWithRetry(repoURL string, retries uint64) (refs []*plumbing.Reference, err error) {
	remoteConfig := &config.RemoteConfig{
		Name: "source",
		URLs: []string{
			repoURL,
		},
	}
	repo := git.NewRemote(memory.NewStorage(), remoteConfig)

	ctx := context.Background()

	backoff := retry.NewExponential(BackoffBaseDelay)
	backoff = retry.WithMaxRetries(retries, backoff)
	backoff = newLoggingBackoff(backoff, "RemoteRepoRefs")

	if err := retry.Do(ctx, backoff, func(_ context.Context) error {
		refs, err = repo.List(&git.ListOptions{PeelingOption: git.AppendPeeled})
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return retry.RetryableError(err)
			}
			if strings.Contains(err.Error(), "status code 429") || strings.Contains(err.Error(), "status 429") || strings.Contains(err.Error(), "Too Many Requests") || strings.Contains(err.Error(), "rate limit") {
				return ErrRateLimit
			}

			return err
		}

		return nil
	}); err != nil {
		logger.Warn("Error: "+err.Error(), slog.Any("repo", repoURL))
		return refs, err
	}

	return refs, nil
}

// RepoName returns name of a repo based off the URL for it.
func RepoName(repoURL string) (name string, e error) {
	u, err := url.Parse(repoURL)
	if err != nil {
		return "", err
	}
	assumedReponame := strings.ToLower(path.Base(u.Path))
	name = strings.TrimSuffix(assumedReponame, ".git")

	return name, nil
}

// RepoTags returns an array of Tag being the (unpeeled, if annotated) tags and associated commits in repoURL.
// An optional repoTagsCache can be supplied to reduce repeated remote connections to the same repo.
// *** Does external calls to verify repos ***
func RepoTags(repoURL string, repoTagsCache RepoTagsCache, httpClient *http.Client) (tags Tags, e error) {
	if repoTagsCache != nil {
		tagsRepoMap, ok := repoTagsCache.Get(repoURL)
		if ok {
			return slices.Collect(maps.Values(tagsRepoMap.Tag)), nil
		}
		if repoTagsCache.IsInvalid(repoURL) {
			return tags, errors.New("repo previously found to be invalid")
		}
	}
	// Cache miss.
	refs, err := getRepoRefs(repoURL, httpClient)
	if err != nil {
		if repoTagsCache != nil {
			if IsRateLimit(err) {
				repoTagsCache.SetInvalidWithTTL(repoURL, 1*time.Hour)
			} else {
				repoTagsCache.SetInvalid(repoURL)
			}
		}

		return tags, err
	}
	tagsMap := make(map[string]Tag)
	for _, ref := range RefTags(refs) {
		// This is used for caching and direct lookup by tag name.
		tagsMap[ref.Name().Short()] = Tag{Tag: ref.Name().Short(), Commit: ref.Hash().String()}
	}
	// Use the unpeeled tag commit where available.
	for tagName, tagInfo := range tagsMap {
		if _, ok := tagsMap[tagName+peeledSuffix]; ok {
			// There exists an equivalent peeled tag, skip the unpeeled one.
			continue
		}
		if strings.HasSuffix(tagName, peeledSuffix) {
			// Use the peeled tag name, but the unpeeled tag's commit.
			tags = append(tags, Tag{Tag: strings.TrimSuffix(tagInfo.Tag, peeledSuffix), Commit: tagInfo.Commit})
			continue
		}
		// It's a lightweight tag, and if not already present (as an unpeeled tag, add it)
		if !slices.Contains(tags, Tag{Tag: tagInfo.Tag, Commit: tagInfo.Commit}) {
			tags = append(tags, Tag{Tag: tagInfo.Tag, Commit: tagInfo.Commit})
		}
	}
	// Sort so that we get consistently ordered output for test validation purposes.
	sort.Sort(tags)
	if repoTagsCache != nil {
		repoTagsCache.Set(repoURL, RepoTagsMap{Tag: tagsMap, NormalizedTag: nil})
	}

	return tags, nil
}

// normalizeRepoTag returns a repo tag normalized.
// It is:
//   - lowercased,
//   - the repo name, if present is removed
//   - any Java package name prefix, if present is removed
//
// finally, it is run through the standard version normalizing treatment
func normalizeRepoTag(tag string, reponame string) (normalizedTag string, err error) {
	// Opportunistically remove parts determined to match the repo name,
	// to ease particularly difficult to normalize cases like 'openj9-0.38.0'.
	prenormalizedTag := strings.TrimPrefix(strings.ToLower(tag), reponame)
	// Deal with the reponame being in the *middle* of the tag like 'hudson-yui2-2800'
	if strings.Contains(prenormalizedTag, reponame) {
		_, after, found := strings.Cut(prenormalizedTag, reponame)
		if found {
			prenormalizedTag = after
		}
	}
	if matches := javaPackageRegex.FindStringSubmatch(prenormalizedTag); len(matches) > 1 {
		prenormalizedTag = matches[1]
	}
	prenormalizedTag = strings.TrimPrefix(prenormalizedTag, "-")
	normalizedTag, err = NormalizeVersion(prenormalizedTag)

	return normalizedTag, err
}

// NormalizeRepoTags returns a map of normalized tags mapping back to original tags and also commit hashes.
// An optional repoTagsCache can be supplied to reduce repeated remote connections to the same repo.
func NormalizeRepoTags(repoURL string, repoTagsCache RepoTagsCache, httpClient *http.Client) (normalizedTags map[string]NormalizedTag, e error) {
	if repoTagsCache != nil {
		tags, ok := repoTagsCache.Get(repoURL)
		if ok && tags.NormalizedTag != nil {
			return tags.NormalizedTag, nil
		}
	}
	// Cache miss.
	assumedReponame, err := RepoName(repoURL)
	if err != nil {
		return nil, err
	}
	tags, err := RepoTags(repoURL, repoTagsCache, httpClient)
	if err != nil {
		return nil, err
	}
	normalizedTags = make(map[string]NormalizedTag)
	for _, t := range tags {
		normalizedTag, err := normalizeRepoTag(strings.ToLower(t.Tag), assumedReponame)
		if err != nil {
			// It's conceivable that not all tags are normalizable or potentially versions.
			continue
		}
		normalizedTags[normalizedTag] = NormalizedTag{
			OriginalTag:        t.Tag,
			Commit:             t.Commit,
			MatchesVersionText: validVersionText.MatchString(normalizedTag),
		}
	}
	if repoTagsCache != nil {
		// The RepoTags() call above will have cached the Tag map already
		repoTagsMap, _ := repoTagsCache.Get(repoURL)
		repoTagsCache.Set(repoURL, RepoTagsMap{Tag: repoTagsMap.Tag, NormalizedTag: normalizedTags})
	}

	return normalizedTags, nil
}

// Return a list of just the references that are tags.
func RefTags(refs []*plumbing.Reference) (tags []*plumbing.Reference) {
	for _, ref := range refs {
		if ref.Name().IsTag() {
			tags = append(tags, ref)
		}
	}

	return tags
}

// Return a list of just the references that are branches.
func RefBranches(refs []*plumbing.Reference) (branches []*plumbing.Reference) {
	for _, ref := range refs {
		if ref.Name().IsBranch() {
			branches = append(branches, ref)
		}
	}

	return branches
}

func getRepoRefs(repoURL string, httpClient *http.Client) ([]*plumbing.Reference, error) {
	if os.Getenv("GITTER_HOST") != "" {
		return gitterRepoRefs(repoURL, httpClient)
	}

	return RemoteRepoRefsWithRetry(repoURL, 3)
}

// Validate the repo by attempting to query it's references.
// *** Does external calls to verify repos ***
func ValidRepo(repoURL string, httpClient *http.Client) (bool, error) {
	_, err := getRepoRefs(repoURL, httpClient)
	return err == nil, err
}

// Otherwise functional repos that don't have any tags are not valid.
// *** Does external calls to verify repos ***
func ValidRepoAndHasUsableRefs(repoURL string, httpClient *http.Client) (bool, error) {
	refs, err := getRepoRefs(repoURL, httpClient)
	if err != nil || len(refs) == 0 {
		return false, err
	}

	return len(RefTags(refs)) > 0, nil
}
