# OSV Monitoring (Metrics & Dashboards)

This directory holds the shared Grafana dashboard stack for OSV. Go services expose
Prometheus metrics, Google Cloud Managed Service for Prometheus (GMP) scrapes them, and
dashboards query them through a GMP frontend.

> **Layout**: This `base/monitoring/` directory contains the shared Grafana manifests,
> provisioning configmaps, and dashboards. It is **not** included in `base/kustomization.yaml`;
> instead, environments opt into the UI explicitly via overlays:
> - [`environments/oss-vdb-test/monitoring/`](../../environments/oss-vdb-test/monitoring/kustomization.yaml):
>   Included from [`environments/oss-vdb-test/kustomization.yaml`](../../environments/oss-vdb-test/kustomization.yaml)
>   and served at `https://monitoring.test.osv.dev`.
> - [`environments/oss-vdb/monitoring/`](../../environments/oss-vdb/monitoring/kustomization.yaml):
>   Included from [`environments/oss-vdb/kustomization.yaml`](../../environments/oss-vdb/kustomization.yaml)
>   and served at `https://monitoring.osv.dev`.
> - Pod scraping (`PodMonitoring`) lives separately in
>   [`base/extra/worker_pod_monitoring.yaml`](../extra/worker_pod_monitoring.yaml), so GMP scrapes
>   metrics in both `oss-vdb-test` and `oss-vdb` while `private` remains untouched.

## Architecture

```mermaid
flowchart LR
  svc["worker / recoverer / gitter / custommetrics<br/>:9090/metrics"] -->|PodMonitoring, 15s| gmp["GMP<br/>(Cloud Monitoring)"]
  ksm["kube-state-metrics"] -->|ClusterPodMonitoring| gmp
  gcp["GCP system metrics<br/>(Cloud Run, Pub/Sub)"] --> gmp
  gmp --> fe["gmp-frontend sidecar<br/>127.0.0.1:9090"]
  fe --> grafana["Grafana 13<br/>behind IAP"]
```

- **Metrics exposition**: [`go/internal/metrics`](../../../../../go/internal/metrics/) defines
  every OSV metric and serves `/metrics` (plus `/healthz`) on port `9090` (`METRICS_PORT`).
  `worker`, `recoverer`, `gitter`, and `custommetrics` call `metrics.StartMetricsServer`, and each
  of their pods declares a container port named `metrics`.
- **Scraping**: [`base/extra/worker_pod_monitoring.yaml`](../extra/worker_pod_monitoring.yaml) is
  a GMP `PodMonitoring` that scrapes the `metrics` port every 15s on pods whose `name` label is
  one of `worker-private`, `workers-reimport`, `workers-cves`, `recoverer`, `gitter`, or
  `custommetrics`.
- **kube-state-metrics**: [`base/ksm/`](../ksm/) deploys KSM to every environment.
  Its `osv-kube-state-metrics` `ClusterPodMonitoring` keeps only `kube_(cronjob|job)*` series to
  avoid duplicating `pod` and `deployment` metrics already collected by GKE's managed KSM and to keep
  costs down.
- **Grafana**: [`grafana_deployment.yaml`](grafana_deployment.yaml) runs
  [Grafana](https://github.com/grafana/grafana) (`grafana/grafana:13.4.0`).
  Configuration uses `GF_*` environment variables and `/etc/grafana/...` paths, with Grafana
  Unified Alerting and analytics disabled (`emptyDir` storage; alerts live in Cloud Monitoring). A
  `gmp-frontend` sidecar (`127.0.0.1:9090`) proxies PromQL queries to Cloud Monitoring for the
  environment's GCP project (`oss-vdb-test` in staging; overlaid to `oss-vdb` in
  [`environments/oss-vdb/monitoring/grafana_deployment.yaml`](../../environments/oss-vdb/monitoring/grafana_deployment.yaml)).
- **ServiceAccount / Workload Identity**: Environment overlays patch `Deployment/grafana` to run as
  `serviceAccountName: osv-monitoring`, which binds via GKE Workload Identity
  ([`environments/oss-vdb-test/service-accounts.yaml`](../../environments/oss-vdb-test/service-accounts.yaml) /
  [`environments/oss-vdb/service-accounts.yaml`](../../environments/oss-vdb/service-accounts.yaml))
  to the read-only `osv-monitoring@<project>.iam.gserviceaccount.com` GSA (`roles/monitoring.viewer`
  and `roles/logging.viewer`).
  On nodes without `GKE_METADATA` enabled yet, the pod temporarily falls back to the node's
  `osv-worker` SA until Phase 2 (`enable_gke_metadata = true`) is rolled out.
- **Access**: [`grafana_ingress.yaml`](grafana_ingress.yaml) puts the service behind IAP with a
  managed certificate (`monitoring.test.osv.dev` in staging; overlaid to `monitoring.osv.dev` with
  `grafana-ingress-ip` static IP in production). Grafana trusts the
  `X-Goog-Authenticated-User-Email` header only from Google Cloud Load Balancer / IAP proxy ranges
  (`GF_AUTH_PROXY_WHITELIST: "35.191.0.0/16, 130.211.0.0/22"`), and users are auto-created with
  the `Viewer` role. The login form and anonymous access are disabled.
- **Provisioning**:
  - [`configmaps/grafana_datasources.yaml`](configmaps/grafana_datasources.yaml) defines
    `GMP (Prometheus)` (uid `gmp`, default), `Cloud Monitoring` (uid `cloud-monitoring`), and
    `Google Cloud Logging` (uid `cloud-logging`, backed by `googlecloud-logging-datasource` installed
    via `GF_PLUGINS_PREINSTALL_SYNC`) for `oss-vdb-test`. The production overlay in
    [`environments/oss-vdb/monitoring/grafana_datasources.yaml`](../../environments/oss-vdb/monitoring/grafana_datasources.yaml)
    keeps the same datasource names/UIDs and switches `Cloud Monitoring` and `Google Cloud Logging`'s
    `defaultProject` to `oss-vdb`.
  - [`configmaps/grafana_dashboards_prov.yaml`](configmaps/grafana_dashboards_prov.yaml) loads
    every JSON file in `/etc/grafana/dashboards`, polling every 10s, with `editable: false`.
  - [`kustomization.yaml`](kustomization.yaml) generates one `grafana-dashboard-*` ConfigMap per
    file in `dashboards/*.json` with `disableNameSuffixHash: true`, mounted together into
    `/etc/grafana/dashboards` via a `projected` volume in
    [`grafana_deployment.yaml`](grafana_deployment.yaml). Splitting per dashboard keeps each
    ConfigMap well under Kubernetes's 256 KiB `metadata.annotations` limit during client-side
    `kubectl apply`, while dashboard changes continue to sync in place without restarting the pod.

## Adding a new metric

1. **Choose where to emit the metric.**
   - **In-process**: Use this for events in a long-running service (`worker`, `recoverer`,
     `gitter`), such as task counts, latencies, and errors. Record the value at the call site.
   - **[`custommetrics`](../../../../../go/cmd/custommetrics/) collector**: Use this for batch
     or dataset state. CronJobs exit too quickly for GMP to scrape them. Instead, have the job
     persist a summary (for example, in `JobData` in Datastore). Then read it in
     [`collector.go`](../../../../../go/cmd/custommetrics/collector.go), which polls Datastore
     and GCS every 5 minutes and sets gauges.
2. **Define the metric** in [`metrics.go`](../../../../../go/internal/metrics/metrics.go) with
   `promauto`, so it is registered with the default registry that `/metrics` serves. Follow the
   existing conventions:
   - Use the `osv_<component>_<name>` naming format.
   - Counters end in `_total`. Gauges do not.
   - Use base units (`_seconds`, `_bytes`).
   - Keep label cardinality low (for example, `source`, `status`, or `error_type`, never record
     IDs).
   - Add a `Record...` helper that defaults empty labels.
   - For counters with known label values, pre-initialize them in `initDefaultSeries()`, so
     panels show `0` instead of "No data".
3. **Test it**: Extend
   [`metrics_test.go`](../../../../../go/internal/metrics/metrics_test.go) (or
   `collector_test.go`) to assert the exposition output.
4. **Make sure the pod gets scraped.** If you emit from a new service:
   - Call `metrics.StartMetricsServer(ctx, port)` from its `main`.
   - Add a `metrics` container port (`9090`) to its manifest.
   - Add its pod `name` label to [`base/extra/worker_pod_monitoring.yaml`](../extra/worker_pod_monitoring.yaml).
5. **Chart it**: Add or update a panel (see below). In PromQL, use the raw metric name (for
   example, `rate(osv_worker_tasks_processed_total[5m])`). GCP system metrics use the GMP form
   (for example, `run_googleapis_com:request_count`).

## Editing dashboards

1. Run Grafana locally against live GMP data:

   ```bash
   gcloud auth application-default login   # required: the script copies your ADC into the containers
   make run-grafana-local                  # defaults to oss-vdb-test; or: make run-grafana-local ARGS=oss-vdb
   ```

   The script ([`tools/run_grafana_local.sh`](../../../../../tools/run_grafana_local.sh)) does
   the following:
   - Starts the same `gmp-frontend` and Grafana images on a private Docker network.
   - Serves Grafana on `http://localhost:3000` with anonymous Admin access.
   - Mounts `dashboards/` read-only.

   You need Docker and read access to Cloud Monitoring in the target project.
2. Edit the dashboard in the UI. Then open **Dashboard settings → JSON Model**, copy the JSON,
   and overwrite the matching file in [`dashboards/`](dashboards/). The local provisioner
   re-reads the files every 10s, so you can reload to verify the result.
3. Follow these rules:
   - **Keep `uid` stable.** `home.json` links to the other dashboards by `/d/<uid>`.
   - Reference the `GMP (Prometheus)` datasource by UID (`{"type": "prometheus", "uid": "gmp"}` or
     `{"type": "prometheus", "uid": "${gmp_datasource}"}` on dashboards with the datasource
     variable).
   - Don't commit local-only changes such as `editable` or an `id`.
4. **To add a new dashboard file**, add a `grafana-dashboard-<name>` entry to `configMapGenerator`
   in [`kustomization.yaml`](kustomization.yaml) **and** add it to the `dashboards` `projected`
   volume in [`grafana_deployment.yaml`](grafana_deployment.yaml). Otherwise, it won't be deployed.
   The home page's dashboard list updates automatically, but the "Where Should I Start?" table in
   `home.json` is written by hand.
5. **Validate**: Run `kubectl kustomize deployment/clouddeploy/gke-workers/environments/oss-vdb-test`,
   `kubectl kustomize deployment/clouddeploy/gke-workers/environments/oss-vdb`, and
   `kubectl kustomize deployment/clouddeploy/gke-workers/environments/oss-vdb/monitoring`,
   and check that the dashboard JSON parses. Changes deploy through the normal `gke-workers`
   Cloud Deploy rollout.
