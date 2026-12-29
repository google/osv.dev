package datastore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"cloud.google.com/go/datastore"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/logger"
)

type RelationsStore struct {
	client *datastore.Client
}

var _ models.RelationsStore = (*RelationsStore)(nil)

func NewRelationsStore(client *datastore.Client) *RelationsStore {
	return &RelationsStore{client: client}
}

func (s *RelationsStore) GetAliases(ctx context.Context, id string) (*models.GetAliasResult, error) {
	var aliasGroups []AliasGroup
	q := datastore.NewQuery("AliasGroup").FilterField("bug_ids", "=", id)
	_, err := s.client.GetAll(ctx, q, &aliasGroups)
	if err != nil {
		return nil, fmt.Errorf("failed to get alias group: %w", err)
	}
	if len(aliasGroups) == 0 {
		return nil, models.ErrNotFound
	}
	if len(aliasGroups) > 1 {
		return nil, errors.New("id belongs to multiple aliases")
	}
	aliasGroup := aliasGroups[0]
	aliases := make([]string, 0, len(aliasGroup.VulnIDs)-1)
	for _, vulnID := range aliasGroup.VulnIDs {
		if vulnID != id {
			aliases = append(aliases, vulnID)
		}
	}
	slices.Sort(aliases)

	return &models.GetAliasResult{
		Aliases:  aliases,
		Modified: aliasGroup.Modified,
	}, nil
}

func (s *RelationsStore) GetRelated(ctx context.Context, id string) (*models.GetRelatedResult, error) {
	var relatedGroup RelatedGroup
	err := s.client.Get(ctx, datastore.NameKey("RelatedGroup", id, nil), &relatedGroup)
	if errors.Is(err, datastore.ErrNoSuchEntity) {
		return nil, models.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get related group: %w", err)
	}
	related := slices.Clone(relatedGroup.RelatedIDs)
	slices.Sort(related)

	return &models.GetRelatedResult{
		Related:  related,
		Modified: relatedGroup.Modified,
	}, nil
}

func (s *RelationsStore) getUpstreamGroup(ctx context.Context, id string) (*UpstreamGroup, error) {
	var groups []UpstreamGroup
	q := datastore.NewQuery("UpstreamGroup").FilterField("db_id", "=", id).Limit(1)
	_, err := s.client.GetAll(ctx, q, &groups)
	if err != nil {
		return nil, fmt.Errorf("failed to get upstream group: %w", err)
	}
	if len(groups) == 0 {
		return nil, models.ErrNotFound
	}

	return &groups[0], nil
}

func (s *RelationsStore) GetUpstream(ctx context.Context, id string) (*models.GetUpstreamResult, error) {
	upstreamGroup, err := s.getUpstreamGroup(ctx, id)
	if err != nil {
		return nil, err
	}
	upstream := slices.Clone(upstreamGroup.UpstreamIDs)
	slices.Sort(upstream)

	return &models.GetUpstreamResult{
		Upstream: upstream,
		Modified: upstreamGroup.Modified,
	}, nil
}

func (s *RelationsStore) GetUpstreamHierarchy(ctx context.Context, id string) (*models.Hierarchy, error) {
	upstreamGroup, err := s.getUpstreamGroup(ctx, id)
	if err != nil {
		return nil, err
	}

	if len(upstreamGroup.UpstreamHierarchy) == 0 {
		return nil, models.ErrNotFound
	}

	var rawHierarchy map[string][]string
	if err = json.Unmarshal(upstreamGroup.UpstreamHierarchy, &rawHierarchy); err == nil {
		return ComputeUpstreamHierarchy(id, rawHierarchy)
	}
	// For some reason, a few upstream hierarchy JSON blobs are strings containing JSON
	// e.g. it contains literally "{\"CVE-123\": [\"CVE-124\"]}" (outer quotes included).
	// Attempt to unmarshal it into a string, then into the map
	var str string
	err2 := json.Unmarshal(upstreamGroup.UpstreamHierarchy, &str)
	if err2 == nil {
		err3 := json.Unmarshal([]byte(str), &rawHierarchy)
		if err3 == nil {
			logger.WarnContext(ctx, "double unmarshal needed for upstream hierarchy", slog.String("id", id))
			return ComputeUpstreamHierarchy(id, rawHierarchy)
		}
	}

	return nil, fmt.Errorf("failed to unmarshal upstream hierarchy JSON: %w", err)
}

const maxDownstreamsPerPrefix = 100

func (s *RelationsStore) GetDownstreamHierarchy(ctx context.Context, id string) (*models.Hierarchy, error) {
	// Read one extra ID to distinguish a complete prefix from a truncated one.
	const pageSize = maxDownstreamsPerPrefix + 1
	base := datastore.NewQuery("UpstreamGroup").FilterField("upstream_ids", "=", id).
		Order("db_id").Limit(pageSize)
	q := base
	downstreams := make(map[string][]string)
	for {
		var groups []UpstreamGroup
		if _, err := s.client.GetAll(ctx, q, &groups); err != nil {
			return nil, fmt.Errorf("failed to query downstream groups: %w", err)
		}
		before := len(downstreams)
		for _, g := range groups {
			vulnID := g.VulnID
			if vulnID == "" && g.Key != nil {
				vulnID = g.Key.Name
			}
			if vulnID != "" {
				downstreams[vulnID] = g.UpstreamIDs
			}
		}
		if len(groups) < pageSize {
			break
		}

		last := groups[len(groups)-1].VulnID
		prefix := models.VulnIDPrefix(last)
		if len(downstreams)-before == pageSize && strings.HasPrefix(groups[0].VulnID, prefix+"-") {
			// An entire page of distinct IDs shares this prefix. Seek past
			// all of "CGA-..." to "CGA." (the byte after '-') without
			// skipping other prefixes such as "CGA2-".
			q = base.FilterField("db_id", ">=", prefix+".")
		} else {
			q = base.FilterField("db_id", ">", last)
		}
	}

	return ComputeDownstreamHierarchy(id, downstreams)
}

func reverseTree(graph map[string][]string) map[string][]string {
	reversed := make(map[string][]string)
	for node, children := range graph {
		for _, child := range children {
			reversed[child] = append(reversed[child], node)
		}
	}
	for k := range reversed {
		slices.Sort(reversed[k])
	}

	return reversed
}

func hasCycle(graph map[string][]string) bool {
	visited := make(map[string]bool)
	recStack := make(map[string]bool)

	var dfs func(node string) bool
	dfs = func(node string) bool {
		visited[node] = true
		recStack[node] = true

		for _, neighbor := range graph[node] {
			if recStack[neighbor] {
				return true
			}
			if !visited[neighbor] {
				if dfs(neighbor) {
					return true
				}
			}
		}

		recStack[node] = false

		return false
	}

	for node := range graph {
		if !visited[node] {
			if dfs(node) {
				return true
			}
		}
	}

	return false
}

// ComputeUpstreamHierarchy computes a directed upstream hierarchy from a raw parent-to-children graph.
func ComputeUpstreamHierarchy(targetID string, rawHierarchy map[string][]string) (*models.Hierarchy, error) {
	if len(rawHierarchy) == 0 {
		return nil, models.ErrNotFound
	}

	reversed := reverseTree(rawHierarchy)
	if hasCycle(reversed) {
		return nil, fmt.Errorf("cycle detected in upstream hierarchy for %s", targetID)
	}

	allChildren := make(map[string]bool)
	for _, children := range rawHierarchy {
		for _, c := range children {
			allChildren[c] = true
		}
	}

	var rootNodes []string
	for child := range allChildren {
		if _, exists := rawHierarchy[child]; !exists {
			rootNodes = append(rootNodes, child)
		}
	}
	slices.Sort(rootNodes)

	return &models.Hierarchy{
		Roots: rootNodes,
		Graph: reversed,
	}, nil
}

// ComputeDownstreamHierarchy computes a directed downstream hierarchy given downstream bug IDs and their upstream lists.
func ComputeDownstreamHierarchy(targetID string, downstreams map[string][]string) (*models.Hierarchy, error) {
	if len(downstreams) == 0 {
		return nil, models.ErrNotFound
	}

	if len(downstreams) > maxDownstreamsPerPrefix {
		// A prefix may span pages, and the dev server supplies the full map.
		// Keep the same deterministic preview regardless of page boundaries.
		counts := make(map[string]int)
		truncated := make(map[string]bool)
		var ids []string
		for _, id := range slices.Sorted(maps.Keys(downstreams)) {
			prefix := models.VulnIDPrefix(id)
			if counts[prefix] == maxDownstreamsPerPrefix {
				truncated[prefix] = true
				continue
			}
			counts[prefix]++
			ids = append(ids, id)
		}
		if len(truncated) != 0 {
			// Omitted intermediates would make a partial DAG misleading.
			return &models.Hierarchy{Roots: ids, TruncatedPrefixes: truncated}, nil
		}
	}

	downstreamMap := make(map[string][]string)
	hasIntermediateParent := make(map[string]bool)

	// Find direct (parent -> child) relationships via transitive reduction.
	for parent := range downstreams {
		for child, upstreams := range downstreams {
			if parent == child {
				continue
			}
			// Check if 'parent' is upstream of 'child'
			if slices.Contains(upstreams, parent) {
				hasIntermediateParent[child] = true

				// Check if there is an intermediate node 'm' between parent and child
				isDirect := true
				for m, mUpstreams := range downstreams {
					if m == parent || m == child {
						continue
					}
					if slices.Contains(mUpstreams, parent) && slices.Contains(upstreams, m) {
						isDirect = false
						break
					}
				}

				if isDirect {
					downstreamMap[parent] = append(downstreamMap[parent], child)
				}
			}
		}
	}

	// Sort child lists for deterministic output
	for k := range downstreamMap {
		slices.Sort(downstreamMap[k])
	}

	// Roots are all downstreams that have no intermediate parent in this set
	var roots []string
	for id := range downstreams {
		if !hasIntermediateParent[id] {
			roots = append(roots, id)
		}
	}
	slices.Sort(roots)

	downstreamMap[targetID] = roots

	if hasCycle(downstreamMap) {
		return nil, fmt.Errorf("cycle detected in downstream hierarchy for %s", targetID)
	}

	return &models.Hierarchy{
		Roots: roots,
		Graph: downstreamMap,
	}, nil
}
