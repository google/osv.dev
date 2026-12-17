# Global & Database
variable "project_id" {
  type        = string
  description = "The GCP Project ID where resources will be provisioned."
}

variable "datastore_name" {
  type        = string
  description = "The name of the Datastore database instance. Default is '(default)'."
  default     = "(default)"
}

variable "postgres_instance_name" {
  type        = string
  description = "The name of the primary Cloud SQL PostgreSQL instance."
  default     = "osv-db"
}

variable "postgres_region" {
  type        = string
  description = "The GCP region for the primary Cloud SQL PostgreSQL instance."
  default     = "us-central1"
}

variable "postgres_tier" {
  type        = string
  description = "The machine tier for the primary Cloud SQL Enterprise Plus instance."
  default     = "db-perf-optimized-N-2"
}

variable "postgres_availability_type" {
  type        = string
  description = "The availability type for the primary Cloud SQL instance (REGIONAL or ZONAL)."
  default     = "ZONAL"
}

variable "postgres_ipv4_enabled" {
  type        = bool
  description = "Whether to assign a public IPv4 address to the primary Cloud SQL instance."
  default     = false
}

variable "postgres_migration_subnetwork" {
  type        = string
  description = "Subnetwork in the default VPC (within var.postgres_region) used by the osv-db-migrate and osv-sourcerepo-sync Cloud Run Jobs for Direct VPC Egress."
  default     = "default"
}

# Identity & Security
variable "worker_service_account_id" {
  type        = string
  description = "The ID to use for the GKE worker service account (max 30 characters)."
  default     = "osv-worker"
}

variable "migrator_service_account_id" {
  type        = string
  description = "The ID to use for the Cloud Run Job database migrations service account (max 30 characters)."
  default     = "osv-migrator"
}

variable "sourcerepo_sync_service_account_id" {
  type        = string
  description = "The ID to use for the Cloud Run Job SourceRepository sync service account (max 30 characters)."
  default     = "osv-sourcerepo-sync"
}

variable "deployment_service_account_email" {
  type        = string
  description = "Optional email of the CI/CD deployment service account granted Cloud Deploy and Cloud SQL migration permissions."
  default     = ""
}

variable "enable_workload_identity" {
  type        = bool
  description = "Phase 1 opt-in: enables the GKE Workload Identity pool on the workers cluster and provisions dedicated per-role Workload Identity service accounts and IAM bindings."
  default     = false
}

variable "enable_gke_metadata" {
  type        = bool
  description = "Phase 2 opt-in (requires enable_workload_identity = true and annotated K8s ServiceAccounts deployed first): enables GKE_METADATA on worker node pools."
  default     = false
}

variable "migrator_deployer_service_account_emails" {
  type        = list(string)
  description = "Service account emails allowed to actAs the database migrations service account (roles/iam.serviceAccountUser) when updating/executing the osv-db-migrate Cloud Run Job."
  default     = []
}

variable "sourcerepo_sync_deployer_service_account_emails" {
  type        = list(string)
  description = "Service account emails allowed to actAs the SourceRepository sync service account (roles/iam.serviceAccountUser) when updating/executing the osv-sourcerepo-sync Cloud Run Job."
  default     = []
}

# Storage
variable "vulnerabilities_export_bucket" {
  type        = string
  description = "The name of the GCS bucket where vulnerability JSON and proto exports are stored."
}

variable "public_export_bucket" {
  type        = bool
  description = "Whether to grant allUsers public read access on the vulnerability export bucket."
  default     = false
}

variable "affected_commits_backups_bucket" {
  type        = string
  description = "The name of the GCS bucket where AffectedCommits database backups are stored."
}

variable "affected_commits_backups_bucket_retention_days" {
  type        = number
  description = "The number of days to retain GCS backups of AffectedCommits."
  default     = 30
}

# Messaging
variable "pubsub_topic_name" {
  type        = string
  description = "The name of the primary worker Pub/Sub task topic."
  default     = "tasks"
}

variable "pubsub_topic_failed_tasks_name" {
  type        = string
  description = "The name of the Pub/Sub topic for failed tasks (DLQ)."
  default     = "failed-tasks"
}

variable "pubsub_subscription_default_work_pool_name" {
  type        = string
  description = "The name of the default work pool Pub/Sub subscription."
  default     = "default"
}

variable "pubsub_subscription_recovery_name" {
  type        = string
  description = "The name of the Pub/Sub subscription for task recovery."
  default     = "recovery"
}

variable "extra_work_pools" {
  type        = list(string)
  description = "Additional dynamic Pub/Sub worker pool subscriptions to create (e.g., reimport, cves)."
  default     = []
}

# Compute
variable "cluster_name" {
  type        = string
  description = "The name of the GKE cluster."
  default     = "workers"
}

variable "cluster_location" {
  type        = string
  description = "The GCP zone where the GKE cluster will be provisioned."
  default     = "us-west2-c"
}

variable "default_pool_res_size" {
  type        = number
  description = "Number of N4 VMs to reserve for the default pool."
  default     = 3
}

variable "highend_pool_res_size" {
  type        = number
  description = "Number of N4 VMs to reserve for the highend pool."
  default     = 2
}

variable "cluster_master_cidr" {
  type        = string
  description = "The private /28 IP range to allocate for the GKE master control plane peering."
  default     = "172.16.0.64/28"
}

variable "gitter_disk_name" {
  type        = string
  description = "The name of the persistent SSD disk for the gitter caching daemon."
  default     = "gitter-disk"
}

variable "gitter_disk_size_gb" {
  type        = number
  description = "The size in GiB of the persistent SSD disk used by the gitter caching daemon."
  default     = 6144 # 6TiB
}

variable "node_pool_node_locations" {
  type        = list(string)
  description = "Node locations (zones) for GKE worker node pools."
  default     = ["us-west2-a", "us-west2-b", "us-west2-c"]
}

# Networking
variable "subnet_name" {
  type        = string
  description = "The name of the private subnet to create for GKE nodes."
  default     = "my-subnet-0"
}

variable "subnet_cidr" {
  type        = string
  description = "The IP range (CIDR) of the GKE private subnet. Must not overlap in the VPC."
  default     = "10.44.0.0/20"
}

variable "router_name" {
  type        = string
  description = "The name of the Cloud Router to create for GKE outbound traffic."
  default     = "router"
}

variable "nat_name" {
  type        = string
  description = "The name of the Cloud NAT configuration to create for GKE outbound traffic."
  default     = "nat-config"
}

variable "logs_bucket" {
  type        = string
  description = "The name of the GCS bucket for access logging."
  default     = ""
}

variable "create_oss_fuzz_subnet" {
  type        = bool
  description = "Whether to create the OSS-Fuzz subnetwork and add it to NAT."
  default     = false
}

