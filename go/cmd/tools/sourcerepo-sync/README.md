# Source Repository Sync Tool (`sourcerepo-sync`)

`sourcerepo-sync` validates and synchronises declarative `SourceRepository` configuration from `source.yaml` (Production) and `source_test.yaml` (Staging) to Cloud Datastore and PostgreSQL (`source_repositories`).

## Usage

From the `go/` module directory:

```bash
# Validate YAML files (no database access required)
go run ./cmd/tools/sourcerepo-sync --file=../source.yaml --validate
go run ./cmd/tools/sourcerepo-sync --file=../source_test.yaml --validate

# Preview Datastore diff (dry-run is enabled by default)
go run ./cmd/tools/sourcerepo-sync --file=../source_test.yaml --project=oss-vdb-test --datastore=true --postgres=false --dry-run=true

# Preview dual-sync against Datastore + PostgreSQL (e.g. via local Cloud SQL tunnel)
POSTGRES_HOST=127.0.0.1 POSTGRES_PORT=5432 POSTGRES_DB=osv POSTGRES_USER="$USER@google.com" POSTGRES_SSLMODE=require \
  go run ./cmd/tools/sourcerepo-sync --file=../source_test.yaml --project=oss-vdb-test --datastore=true --postgres=true --postgres-iam-auth=true --dry-run=true
```

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--file` | `""` | Path to `source.yaml` or `source_test.yaml` |
| `--project` | `$GOOGLE_CLOUD_PROJECT` | GCP project ID for Cloud Datastore |
| `--datastore` | `true` | Sync declarative config to Cloud Datastore (preserves runtime sync fields and skips `oss-fuzz`) |
| `--postgres` | `false` | Sync declarative config to PostgreSQL (`source_repositories`, configured via `POSTGRES_*` env vars) |
| `--postgres-iam-auth` | `false` | Fetch a Cloud SQL IAM login token via ADC (`sqlservice.login`) when `POSTGRES_PASSWORD` is empty |
| `--seed-sync-states` | `false` | Copy missing runtime sync states from Datastore into PostgreSQL `source_sync_states` (`ON CONFLICT DO NOTHING`) |
| `--dry-run` | `true` | Preview sync operations without modifying Datastore or PostgreSQL |
| `--validate` | `false` | Validate YAML configuration only without connecting to databases |
| `--verbose` | `true` | Log individual creations, field diffs, and deletions |

## Cloud Build & Cloud Run Job

Pushes to `master` modifying `source.yaml` or `source_test.yaml` trigger [`tools/sourcerepo-sync/source_build.yaml`](../../../../tools/sourcerepo-sync/source_build.yaml), which builds the `sourcerepo-sync` target from [`go/Dockerfile`](../../../Dockerfile) and executes the private `osv-sourcerepo-sync` Cloud Run Job in `oss-vdb` and `oss-vdb-test`.
