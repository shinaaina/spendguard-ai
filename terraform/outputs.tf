output "runtime_service_account_email" {
  description = "Email of the least-privilege SpendGuard AI runtime service account."
  value       = google_service_account.spendguard_runtime.email
}

output "artifact_registry_repository_url" {
  description = "Docker repository URI in Google Artifact Registry."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.spendguard_repo.repository_id}"
}

output "secret_manager_resource_names" {
  description = "Resource names of provisioned Secret Manager containers."
  value       = [for s in google_secret_manager_secret.spendguard_secrets : s.name]
}

output "enabled_googleapis" {
  description = "Google Cloud APIs enabled for SpendGuard AI."
  value       = sort([for api in google_project_service.spendguard_apis : api.service])
}
