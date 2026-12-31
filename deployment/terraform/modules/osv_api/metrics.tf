# Log-based metrics derived from existing Cloud Run access logs on osv-grpc-v1.
# These incur zero additional Cloud Logging ingestion volume and capture every
# public API endpoint (GetVulnById, QueryAffected, QueryAffectedBatch,
# DetermineVersion, QueryUbuntuPackageMapping, ImportFindings).
#
# In GMP PromQL, Cloud Monitoring exposes these as:
#   logging_googleapis_com:user_osv_scanner_requests
#   logging_googleapis_com:user_osv_api_client_requests
#
# All label extractors use strict RE2 allowlists to prevent unbounded label
# cardinality from spoofed User-Agent headers on the unauthenticated public API.

resource "google_logging_metric" "osv_scanner_requests" {
  project     = var.project_id
  name        = "osv_scanner_requests"
  description = "Request count to osv-grpc-v1 from OSV-Scanner and OSV-SCALIBR clients, segmented by command, bucketed version, GitHub Action flag, endpoint, and HTTP status class."
  filter      = <<-EOT
    resource.type="cloud_run_revision"
    AND resource.labels.service_name="osv-grpc-v1"
    AND logName="projects/${var.project_id}/logs/run.googleapis.com%2Frequests"
    AND httpRequest.userAgent=~"^(osv-scanner([_/]|-api$)|osv-scalibr/)"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"

    labels {
      key         = "client"
      value_type  = "STRING"
      description = "Client family (osv-scanner, osv-scanner-api, or osv-scalibr)."
    }
    labels {
      key         = "command"
      value_type  = "STRING"
      description = "Allowlisted osv-scanner subcommand (scan-source, scan-image, scan, fix), or empty for legacy/other clients."
    }
    labels {
      key         = "version"
      value_type  = "STRING"
      description = "Major.minor version extracted from User-Agent (e.g. 2.7, 0.5), or empty if absent/unrecognized."
    }
    labels {
      key         = "is_ghaction"
      value_type  = "STRING"
      description = "Set to _GHAction when built for osv-scanner-action, otherwise empty."
    }
    labels {
      key         = "endpoint"
      value_type  = "STRING"
      description = "Normalized API endpoint path group."
    }
    labels {
      key         = "status_class"
      value_type  = "STRING"
      description = "Leading digit of HTTP response status code (2, 4, 5)."
    }
  }

  label_extractors = {
    "client"       = "REGEXP_EXTRACT(httpRequest.userAgent, \"^(osv-scanner-api|osv-scanner|osv-scalibr)(?:$|[_/])\")"
    "command"      = "REGEXP_EXTRACT(httpRequest.userAgent, \"^osv-scanner_(scan-source|scan-image|scan|fix)(?:/|$)\")"
    "version"      = "REGEXP_EXTRACT(httpRequest.userAgent, \"^(?:osv-scanner(?:_(?:scan-source|scan-image|scan|fix))?|osv-scalibr)/([0-9][.][0-9]{1,2})(?:[.][0-9]{1,3})?(?:_|-|$)\")"
    "is_ghaction"  = "REGEXP_EXTRACT(httpRequest.userAgent, \"(_GHAction)\")"
    "endpoint"     = "REGEXP_EXTRACT(httpRequest.requestUrl, \"^https?://[^/]+/(v1/vulns|v1/querybatch|v1/query|v1experimental/determineversion|v1experimental/ubuntu/binary-to-source|v1experimental/importfindings)(?:[/?#]|$)\")"
    "status_class" = "REGEXP_EXTRACT(httpRequest.status, \"^([0-9])\")"
  }
}

resource "google_logging_metric" "osv_api_client_requests" {
  project     = var.project_id
  name        = "osv_api_client_requests"
  description = "Total request count to osv-grpc-v1 grouped by allowlisted first-party client family and endpoint, providing the denominator for OSV-Scanner traffic share."
  filter      = <<-EOT
    resource.type="cloud_run_revision"
    AND resource.labels.service_name="osv-grpc-v1"
    AND logName="projects/${var.project_id}/logs/run.googleapis.com%2Frequests"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"

    labels {
      key         = "client"
      value_type  = "STRING"
      description = "Allowlisted client family (osv-scanner, osv-scanner-api, osv-scalibr), or empty for all other callers."
    }
    labels {
      key         = "endpoint"
      value_type  = "STRING"
      description = "Normalized API endpoint path group."
    }
  }

  label_extractors = {
    "client"   = "REGEXP_EXTRACT(httpRequest.userAgent, \"^(osv-scanner-api|osv-scanner|osv-scalibr)(?:$|[_/])\")"
    "endpoint" = "REGEXP_EXTRACT(httpRequest.requestUrl, \"^https?://[^/]+/(v1/vulns|v1/querybatch|v1/query|v1experimental/determineversion|v1experimental/ubuntu/binary-to-source|v1experimental/importfindings)(?:[/?#]|$)\")"
  }
}
