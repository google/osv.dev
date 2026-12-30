package datastore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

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

const (
	// maxDownstreamGroups caps the number of UpstreamGroup entities fetched when
	// building a downstream hierarchy for a single vulnerability.
	maxDownstreamGroups = 20_000
	// maxDownstreamReductionChecks caps inner-loop transitive-reduction lookups
	// to bound CPU time on pathological dense downstream graphs.
	maxDownstreamReductionChecks = 5_000_000
)

func (s *RelationsStore) GetDownstreamHierarchy(ctx context.Context, id string) (*models.Hierarchy, error) {
	var groups []UpstreamGroup
	q := datastore.NewQuery("UpstreamGroup").FilterField("upstream_ids", "=", id).Limit(maxDownstreamGroups + 1)
	_, err := s.client.GetAll(ctx, q, &groups)
	if err != nil {
		return nil, fmt.Errorf("failed to query downstream groups: %w", err)
	}
	if len(groups) == 0 {
		return nil, models.ErrNotFound
	}
	if len(groups) > maxDownstreamGroups {
		logger.WarnContext(ctx, "downstream groups truncated at limit", slog.String("id", id), slog.Int("limit", maxDownstreamGroups))
		groups = groups[:maxDownstreamGroups]
	}

	downstreams := make(map[string][]string, len(groups))
	for _, g := range groups {
		vulnID := g.VulnID
		if vulnID == "" && g.Key != nil {
			vulnID = g.Key.Name
		}
		if vulnID != "" {
			downstreams[vulnID] = g.UpstreamIDs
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

const maxDownstreamsPerPrefix = 100

// ComputeDownstreamHierarchy limits each ID prefix before comparing downstream pairs.
func ComputeDownstreamHierarchy(targetID string, downstreams map[string][]string) (*models.Hierarchy, error) {
	return computeDownstreamHierarchy(targetID, downstreams, maxDownstreamsPerPrefix)
}

func computeDownstreamHierarchy(targetID string, downstreams map[string][]string, limit int) (*models.Hierarchy, error) {
	if len(downstreams) == 0 {
		return nil, models.ErrNotFound
	}

	var truncated map[string]int
	if len(downstreams) > limit {
		// Sort before selecting so the same records are shown on every request.
		counts := make(map[string]int)
		selected := make(map[string][]string)
		for _, id := range slices.Sorted(maps.Keys(downstreams)) {
			prefix := models.VulnIDPrefix(id)
			if counts[prefix] == limit {
				if truncated == nil {
					truncated = make(map[string]int)
				}
				truncated[prefix] = limit

				continue
			}
			counts[prefix]++
			selected[id] = downstreams[id]
		}
		downstreams = selected
	}

	downstreamMap := make(map[string][]string)
	hasIntermediateParent := make(map[string]bool)

	// Index only upstream IDs that belong to this downstream set (excluding self-loops)
	// so transitive reduction inspects in-neighbors in O(1) instead of scanning all nodes.
	upstreamSets := make(map[string]map[string]struct{})
	for child, upstreams := range downstreams {
		var set map[string]struct{}
		for _, u := range upstreams {
			if u == child {
				continue
			}
			if _, ok := downstreams[u]; !ok {
				continue
			}
			if set == nil {
				set = make(map[string]struct{})
			}
			set[u] = struct{}{}
		}
		if len(set) > 0 {
			upstreamSets[child] = set
		}
	}

	checks := 0
	// Find direct (parent -> child) relationships via transitive reduction.
	for child, parents := range upstreamSets {
		hasIntermediateParent[child] = true

		// Only parents that themselves have an upstream inside downstreams can act
		// as an intermediate node m between another parent and child.
		var intermediates []string
		for m := range parents {
			if len(upstreamSets[m]) > 0 {
				intermediates = append(intermediates, m)
			}
		}

		for parent := range parents {
			isDirect := true
			for _, m := range intermediates {
				if m == parent {
					continue
				}
				checks++
				if checks > maxDownstreamReductionChecks {
					return nil, fmt.Errorf("downstream hierarchy for %s exceeds transitive reduction limit", targetID)
				}
				if _, ok := upstreamSets[m][parent]; ok {
					isDirect = false
					break
				}
			}

			if isDirect {
				downstreamMap[parent] = append(downstreamMap[parent], child)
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
		Roots:             roots,
		Graph:             downstreamMap,
		TruncatedPrefixes: truncated,
	}, nil
}
