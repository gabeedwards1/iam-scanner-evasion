# Added by the harness to a temporary copy of each case before `terraform plan`. Never added to the source
# folders that the scanners read. Dummy credentials and skipped lookups mean plan makes no AWS calls.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.75.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "dummy"
  secret_key                  = "dummy"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
