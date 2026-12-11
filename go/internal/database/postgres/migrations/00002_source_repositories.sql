-- +goose Up
CREATE TYPE source_repo_type AS ENUM ('git', 'bucket', 'rest');

CREATE TABLE source_repositories (
    name TEXT COLLATE "C" PRIMARY KEY,
    type source_repo_type NOT NULL,
    id_prefixes TEXT[] COLLATE "C",
    strictness BOOLEAN NOT NULL DEFAULT FALSE,
    archived BOOLEAN NOT NULL DEFAULT FALSE,
    ignore_patterns TEXT[] COLLATE "C",
    extension TEXT COLLATE "C" NOT NULL DEFAULT '',
    key_path TEXT COLLATE "C" NOT NULL DEFAULT '',
    accepted_ecosystems TEXT[] COLLATE "C",
    link TEXT COLLATE "C" NOT NULL DEFAULT '',
    human_link TEXT COLLATE "C" NOT NULL DEFAULT '',
    work_pool TEXT COLLATE "C" NOT NULL DEFAULT '',
    ignore_git BOOLEAN NOT NULL DEFAULT FALSE,
    detect_cherrypicks BOOLEAN NOT NULL DEFAULT FALSE,
    consider_all_branches BOOLEAN NOT NULL DEFAULT FALSE,
    versions_from_repo BOOLEAN NOT NULL DEFAULT FALSE,
    config JSONB NOT NULL,
    -- Type-specific fetch configuration wrapped in a single top-level key matching `type`:
    --   git:    {"git":    {"url": "...", "branch": "...", "directory_path": "..."}}
    --   bucket: {"bucket": {"name": "...", "directory_path": "..."}}
    --   rest:   {"rest":   {"url": "..."}}
    -- Enforces exact allowed keys (via JSONB `-` key removal) and a non-empty required URL/name.
    CONSTRAINT chk_source_repositories_config CHECK (
        jsonb_typeof(config) = 'object'
        AND config ? type::text
        AND config - type::text = '{}'::jsonb
        AND jsonb_typeof(config->type::text) = 'object'
        AND (CASE type
            WHEN 'git' THEN
                (config->'git') - ARRAY['url', 'branch', 'directory_path'] = '{}'::jsonb
                AND jsonb_typeof(config->'git'->'url') = 'string'
                AND config->'git'->>'url' <> ''
            WHEN 'bucket' THEN
                (config->'bucket') - ARRAY['name', 'directory_path'] = '{}'::jsonb
                AND jsonb_typeof(config->'bucket'->'name') = 'string'
                AND config->'bucket'->>'name' <> ''
            WHEN 'rest' THEN
                (config->'rest') - ARRAY['url'] = '{}'::jsonb
                AND jsonb_typeof(config->'rest'->'url') = 'string'
                AND config->'rest'->>'url' <> ''
        END) IS TRUE
    )
);

CREATE TABLE source_sync_states (
    source_name TEXT COLLATE "C" PRIMARY KEY REFERENCES source_repositories(name) ON DELETE CASCADE,
    last_synced_commit TEXT COLLATE "C" NOT NULL DEFAULT '',
    last_updated TIMESTAMPTZ,
    rest_http_last_modified TIMESTAMPTZ,
    ignore_last_import_time BOOLEAN NOT NULL DEFAULT FALSE,
    ignore_deletion_threshold BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Dedicated least-privilege role for the osv-sourcerepo-sync Cloud Run Job.
-- Grants full DML on source_repositories and read/seed-only (SELECT, INSERT)
-- on source_sync_states so config sync cannot overwrite live importer checkpoints.
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sourcerepo_sync_role') THEN
        CREATE ROLE sourcerepo_sync_role NOLOGIN;
    END IF;
END
$$;
-- +goose StatementEnd

GRANT USAGE ON SCHEMA public TO sourcerepo_sync_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE source_repositories TO sourcerepo_sync_role;
GRANT SELECT, INSERT ON TABLE source_sync_states TO sourcerepo_sync_role;

-- +goose Down
-- Note: sourcerepo_sync_role is intentionally retained on Down because PostgreSQL
-- roles are cluster-wide (shared across databases and Cloud SQL user bindings).
DROP TABLE source_sync_states;
DROP TABLE source_repositories;
DROP TYPE source_repo_type;
