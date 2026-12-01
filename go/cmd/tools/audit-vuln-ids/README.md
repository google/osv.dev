# `audit-vuln-ids`

Read-only CLI utility to audit existing vulnerability IDs and source prefix attributions in Cloud Datastore (`Vulnerability`) and Google Cloud Storage (`all/pb/*.pb`).

## Checks Performed

1. **Datastore `Vulnerability` Keys**: Streams all `Vulnerability` keys via sharded index-only queries and verifies every ID passes `schema.IsValidID` (`^[a-zA-Z0-9:_.-]+$`, not `.` or `..`, length `<= 256`).
2. **Source & Prefix Attribution (`-check-prefixes`)**: Streams `Vulnerability.source_id` projections and verifies each record's `source_id` (`<source>:<path>`) maps to a known `SourceRepository` whose `db_prefix` (`IDPrefixes`) matches the record ID.
3. **GCS `all/pb/` Objects**: Lists objects under `all/pb/` via `ObjectsFast` and verifies every object ends in `.pb` and has a valid OSV ID.

## Usage

Run from the `go/` module directory:

```bash
# Audit staging (oss-vdb-test / gs://osv-test-vulnerabilities)
cd go && go run ./cmd/tools/audit-vuln-ids -project=oss-vdb-test

# Audit production (oss-vdb / gs://osv-vulnerabilities)
cd go && go run ./cmd/tools/audit-vuln-ids -project=oss-vdb
```
