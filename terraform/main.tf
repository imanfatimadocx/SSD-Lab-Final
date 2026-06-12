terraform {
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.23"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.5"
    }
  }
}

provider "kubernetes" {
  config_path = "~/.kube/config"
}

resource "random_password" "aes_key" {
  length  = 64
  special = false
}

resource "kubernetes_namespace_v1" "safesocket" {
  metadata {
    name = "safesocket"
  }
}

resource "kubernetes_secret_v1" "safesocket_secrets" {
  metadata {
    name      = "safesocket-secrets"
    namespace = kubernetes_namespace_v1.safesocket.metadata[0].name
  }
  data = {
    "aes-key" = random_password.aes_key.result
  }
}
