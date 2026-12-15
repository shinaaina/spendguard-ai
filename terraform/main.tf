terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

locals {
  required_apis = toset([
    "aiplatform.googleapis.com",
    "secretmanager.googleapis.com",
    "logging.googleapis.com",
    "cloudtrace.googleapis.com",
    "artifactregistry.googleapis.com",
    "dlp.googleapis.com",
  ])

  least_privilege_roles = toset([
    "roles/aiplatform.user",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
    "roles/dlp.user",
  ])
}

# 1. Enable Required Google Cloud APIs
resource "google_project_service" "spendguard_apis" {
  for_each           = local.required_apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# 2. Dedicated Least-Privilege Runtime Service Account for SpendGuard AI
resource "google_service_account" "spendguard_runtime" {
  account_id   = var.service_account_id
  display_name = "SpendGuard AI Runtime Service Account"
  description  = "Least-privilege identity for SpendGuard AI on Vertex AI Agent Engine"
  project      = var.project_id

  depends_on = [google_project_service.spendguard_apis]
}

resource "google_project_iam_member" "spendguard_runtime_roles" {
  for_each = local.least_privilege_roles
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.spendguard_runtime.email}"
}

# 3. Artifact Registry Repository for Agent Container Artifacts
resource "google_artifact_registry_repository" "spendguard_repo" {
  location      = var.region
  repository_id = var.artifact_repo_id
  description   = "Container & artifact repository for SpendGuard AI deployments"
  format        = "DOCKER"
  project       = var.project_id

  labels = {
    app         = "spendguard-ai"
    environment = var.environment
    managed_by  = "terraform"
  }

  depends_on = [google_project_service.spendguard_apis]
}

# 4. Secret Manager Secret Containers (Payloads populated out-of-band; NEVER in Terraform state)
resource "google_secret_manager_secret" "spendguard_secrets" {
  for_each  = toset(var.secret_ids)
  secret_id = each.value
  project   = var.project_id

  labels = {
    app         = "spendguard-ai"
    environment = var.environment
  }

  replication {
    auto {}
  }

  depends_on = [google_project_service.spendguard_apis]
}

resource "google_secret_manager_secret_iam_member" "spendguard_secret_accessor" {
  for_each  = google_secret_manager_secret.spendguard_secrets
  project   = var.project_id
  secret_id = each.value.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.spendguard_runtime.email}"
}
