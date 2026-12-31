# sourcerepo-sync

Synchronises declarative `SourceRepository` configuration from [`source.yaml`](../../source.yaml) (Production) and [`source_test.yaml`](../../source_test.yaml) (Staging) to Cloud Datastore and PostgreSQL (`source_repositories`).

The sync CLI is implemented in Go under [`go/cmd/tools/sourcerepo-sync/`](../../go/cmd/tools/sourcerepo-sync/README.md).

## How it runs

* **Pre-merge validation**: [`run_tests.sh`](run_tests.sh) runs `sourcerepo-sync --validate` against both `source.yaml` and `source_test.yaml` in GitHub Actions (`.github/workflows/tests.yml`) and Cloud Build (`osv/cloudbuild.yaml`).
* **Post-merge sync**: Pushes to `master` modifying `source.yaml` or `source_test.yaml` trigger Cloud Build using [`source_build.yaml`](source_build.yaml), which builds `gcr.io/oss-vdb/sourcerepo-sync:$COMMIT_SHA` from [`go/Dockerfile`](../../go/Dockerfile) and updates + executes the private `osv-sourcerepo-sync` Cloud Run Job in both `oss-vdb` and `oss-vdb-test`.
* **Runtime state safety**: Declarative sync updates configuration fields only and preserves live importer checkpoints (`last_synced_hash`, `last_update_date`, `rest_http_last_modified`, `ignore_last_import_time`, `ignore_deletion_threshold`) in Datastore and `source_sync_states` in PostgreSQL. The legacy Datastore-only `oss-fuzz` entity is ignored and never modified or deleted.
