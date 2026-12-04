terraform {
  required_version = ">= 1.7.0"

  required_providers {
    mgc = {
      source  = "MagaluCloud/mgc"
      version = ">= 0.56.0"
    }
  }

  backend "s3" {}
}
