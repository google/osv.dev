#!/bin/bash -ex

# Install dependencies only if not running in Cloud Build
if [ -z "$CLOUDBUILD" ]; then
  poetry sync
fi
poetry run python -m unittest osv.bug_test
poetry run python -m unittest osv.gcs_test
poetry run python -m unittest osv.impact_test
poetry run python -m unittest osv.models_repo_name_test
poetry run python -m unittest osv.purl_helpers_test
poetry run python -m unittest osv.request_helper_test
poetry run python -m unittest osv.semver_index_test
poetry run python -m unittest osv.pubsub_test
poetry run python -m unittest osv.models_test
poetry run python -m unittest osv.sources_test

# Run all osv.ecosystems tests
poetry run python -m unittest discover osv/ecosystems/ "*_test.py" .

# Run the validation for the go/python datastore models
cd ./go/internal/database/datastore/internal/validate/ && ./run_validate.sh
