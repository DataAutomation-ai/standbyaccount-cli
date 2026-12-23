variable "account_id" {
  description = "Owner-approved Enclave owner account (portfolio exception, 2026-12-17). Pinned: this stack refuses to plan anywhere else."
  type        = string
  default     = "899867382621"
  validation {
    condition     = var.account_id == "899867382621"
    error_message = "The Nitro fleet is approved only in account 899867382621 (owner portfolio exception, 2026-12-17)."
  }
}

variable "allowed_pcr0" {
  description = "Published enclave image measurements (96-hex PCR0) the launcher will start. Empty = every launch refused."
  type        = list(string)
  default     = []
}

variable "parent_ami_by_region" {
  description = "JSON object string {region: ami} from the regional stacks' parent_ami outputs."
  type        = string
}
variable "subnet_by_region" { type = string }
variable "security_group_by_region" { type = string }
variable "kms_key_by_region" { type = string }
variable "eif_bucket_by_region" { type = string }

variable "launcher_token_sha256" {
  description = "SHA-256 (hex) of the launcher bearer token the control plane presents. The token itself lives only in Netlify env + secrets-bundle."
  type        = string
  sensitive   = true
}

variable "agent_bundle_sha256" {
  description = "SHA-256 (hex) of the pinned parent-agent bundle (pb-nitro-parent.tgz) uploaded per region."
  type        = string
}

variable "launcher_zip_path" {
  description = "Path to the built launcher Lambda zip (cloud/nitro build script output)."
  type        = string
  default     = "build/pb-nitro-launcher.zip"
}

variable "tags" {
  type    = map(string)
  default = { project = "standbyaccount", component = "nitro-runner", managed_by = "terraform" }
}
