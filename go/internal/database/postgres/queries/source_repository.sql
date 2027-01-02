-- name: GetSourceRepository :one
SELECT
    r.*,
    COALESCE(s.last_synced_commit, '')::text AS last_synced_commit,
    s.last_updated,
    s.rest_http_last_modified,
    COALESCE(s.ignore_last_import_time, FALSE)::boolean AS ignore_last_import_time,
    COALESCE(s.ignore_deletion_threshold, FALSE)::boolean AS ignore_deletion_threshold
FROM source_repositories r
LEFT JOIN source_sync_states s ON s.source_name = r.name
WHERE r.name = @name;

-- name: ListSourceRepositories :many
SELECT
    r.*,
    COALESCE(s.last_synced_commit, '')::text AS last_synced_commit,
    s.last_updated,
    s.rest_http_last_modified,
    COALESCE(s.ignore_last_import_time, FALSE)::boolean AS ignore_last_import_time,
    COALESCE(s.ignore_deletion_threshold, FALSE)::boolean AS ignore_deletion_threshold
FROM source_repositories r
LEFT JOIN source_sync_states s ON s.source_name = r.name
ORDER BY r.name ASC;

-- name: UpsertSourceRepositoryConfig :exec
INSERT INTO source_repositories (
    name,
    type,
    id_prefixes,
    strictness,
    archived,
    ignore_patterns,
    extension,
    key_path,
    accepted_ecosystems,
    link,
    human_link,
    work_pool,
    ignore_git,
    detect_cherrypicks,
    consider_all_branches,
    versions_from_repo,
    config
) VALUES (
    @name,
    @type,
    @id_prefixes,
    @strictness,
    @archived,
    @ignore_patterns,
    @extension,
    @key_path,
    @accepted_ecosystems,
    @link,
    @human_link,
    @work_pool,
    @ignore_git,
    @detect_cherrypicks,
    @consider_all_branches,
    @versions_from_repo,
    @config
)
ON CONFLICT (name) DO UPDATE SET
    type = EXCLUDED.type,
    id_prefixes = EXCLUDED.id_prefixes,
    strictness = EXCLUDED.strictness,
    archived = EXCLUDED.archived,
    ignore_patterns = EXCLUDED.ignore_patterns,
    extension = EXCLUDED.extension,
    key_path = EXCLUDED.key_path,
    accepted_ecosystems = EXCLUDED.accepted_ecosystems,
    link = EXCLUDED.link,
    human_link = EXCLUDED.human_link,
    work_pool = EXCLUDED.work_pool,
    ignore_git = EXCLUDED.ignore_git,
    detect_cherrypicks = EXCLUDED.detect_cherrypicks,
    consider_all_branches = EXCLUDED.consider_all_branches,
    versions_from_repo = EXCLUDED.versions_from_repo,
    config = EXCLUDED.config;

-- name: DeleteSourceRepository :exec
DELETE FROM source_repositories
WHERE name = @name;

-- name: UpsertSourceSyncState :exec
INSERT INTO source_sync_states (
    source_name,
    last_synced_commit,
    last_updated,
    rest_http_last_modified,
    ignore_last_import_time,
    ignore_deletion_threshold,
    updated_at
) VALUES (
    @source_name,
    @last_synced_commit,
    @last_updated,
    @rest_http_last_modified,
    @ignore_last_import_time,
    @ignore_deletion_threshold,
    NOW()
)
ON CONFLICT (source_name) DO UPDATE SET
    last_synced_commit = EXCLUDED.last_synced_commit,
    last_updated = EXCLUDED.last_updated,
    rest_http_last_modified = EXCLUDED.rest_http_last_modified,
    ignore_last_import_time = EXCLUDED.ignore_last_import_time,
    ignore_deletion_threshold = EXCLUDED.ignore_deletion_threshold,
    updated_at = NOW();

-- name: SeedSourceSyncState :exec
INSERT INTO source_sync_states (
    source_name,
    last_synced_commit,
    last_updated,
    rest_http_last_modified,
    ignore_last_import_time,
    ignore_deletion_threshold,
    updated_at
) VALUES (
    @source_name,
    @last_synced_commit,
    @last_updated,
    @rest_http_last_modified,
    @ignore_last_import_time,
    @ignore_deletion_threshold,
    NOW()
)
ON CONFLICT (source_name) DO NOTHING;
