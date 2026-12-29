FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS GO_BUILD

ARG GOOSE_VERSION=3.28.0
ARG CLOUD_SQL_PROXY_VERSION=2.26.0
WORKDIR /build/
RUN GOBIN=$(pwd) go install \
  -tags='no_clickhouse no_libsql no_mssql no_mysql no_redshift no_sqlite3 no_turso no_vertica no_ydb' \
  github.com/pressly/goose/v3/cmd/goose@v${GOOSE_VERSION}
RUN GOBIN=$(pwd) go install \
  github.com/GoogleCloudPlatform/cloud-sql-proxy/v2@v${CLOUD_SQL_PROXY_VERSION}

FROM gcr.io/google.com/cloudsdktool/google-cloud-cli:alpine@sha256:f33bd5b0a734c5728b84172a8b6d84a669b25629a7a4d782c24c57b494870334

COPY --from=GO_BUILD /build/goose /usr/bin/goose
COPY --from=GO_BUILD /build/cloud-sql-proxy /usr/bin/cloud-sql-proxy
COPY entrypoint.bash /builder/entrypoint.bash
RUN chmod +x /builder/entrypoint.bash

ENTRYPOINT ["/builder/entrypoint.bash"]
