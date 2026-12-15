variable "account_id" {
  description = "AWS account the stack may touch (provider allowed_account_ids guard)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "allowed_cidr" {
  description = "Only source allowed to reach TCP 80/443: your public IP as a /32."
  type        = string

  validation {
    condition     = can(cidrhost(var.allowed_cidr, 0)) && endswith(var.allowed_cidr, "/32")
    error_message = "allowed_cidr must be a single IPv4 address as a /32, e.g. 203.0.113.10/32."
  }
}

variable "dll_dir" {
  description = "Folder laid out like the CI artifact: x64/crowdsec-iis-bouncer.dll and x86/crowdsec-iis-bouncer.dll."
  type        = string

  validation {
    condition     = fileexists("${var.dll_dir}/x64/crowdsec-iis-bouncer.dll") && fileexists("${var.dll_dir}/x86/crowdsec-iis-bouncer.dll")
    error_message = "dll_dir must contain x64/crowdsec-iis-bouncer.dll and x86/crowdsec-iis-bouncer.dll."
  }
}

variable "instance_type" {
  description = "EC2 instance type. t3.large: IIS with four app pools, CrowdSec with CRS and test 21's ten 16 MB bodies need more than 4 GiB."
  type        = string
  default     = "t3.large"
}

variable "vpc_cidr" {
  description = "CIDR of the throwaway VPC; the public subnet is its first /24."
  type        = string
  default     = "10.42.0.0/16"
}
