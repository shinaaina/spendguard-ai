variable "project_id" {
  description = "Target Google Cloud project ID (use a fictional ID in example configs)."
  type        = string
}

variable "region" {
  description = "Primary Google Cloud region for Vertex AI Agent Engine and Artifact Registry."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (development, staging, production)."
  type        = string
  default     = "staging"

  validation {
    condition     = contains(["development", "staging", "production"], var.environment)
    error_message = "environment must be one of: development, staging, production."
  }
}

variable "service_account_id" {
  description = "Account ID for the least-privilege SpendGuard runtime Service Account."
  type        = string
  default     = "spendguard-agent-sa"
}

variable "artifact_repo_id" {
  description = "Artifact Registry repository name for SpendGuard container images."
  type        = string
  default     = "spendguard-agents"
}

variable "secret_ids" {
  description = "Secret Manager secret container IDs provisioned without secret values."
  type        = list(string)
  default = [
    "spendguard-oncall-webhook-token",
    "spendguard-session-db-url",
  ]
}
