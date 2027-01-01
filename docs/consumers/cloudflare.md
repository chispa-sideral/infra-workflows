# Cloudflare infrastructure examples

Use these examples in the consumer's reviewed `infra/` root. Follow the
[adoption guide](../../CONSUMERS.md) to declare providers, commit the lockfile,
and sign your scope.

## The stack's Cloudflare login

Declare the permissions of the stack in its signed scope, and each job gets its
own token through `CLOUDFLARE_API_TOKEN`:

```yaml
stacks:
  - id: default
    adapter: opentofu
    path: infra
    cloudflare:
      preview:
        account: [Cloudflare Tunnel Read]
        zone: [DNS Read]
      apply:
        account: [Cloudflare Tunnel Write]
        zone: [DNS Write]
      zones: ['<zone ID>']
```

This is meant for the DNS records and tunnels below; other resources need their
own groups. See [the field's rules](../usage.md#the-cloudflare-permissions-of-a-stack),
and [stacks of another tenant](../usage.md#stacks-of-another-tenant) for zones in
another organization's account. Without the field, a stack uses the tenant's shared
Cloudflare login, if it has one.

## DNS record and generated application secret

`infra/main.tf` creates a DNS record and a random session key, and writes the key
to a GitHub Actions secret. To keep the key in an encrypted file in the
repository instead, emit it as a sensitive output and follow the
[SOPS example](credentials.md#example-an-in-repo-sops-file).

```hcl
terraform {
  required_providers {
    cloudflare = { source = "cloudflare/cloudflare", version = "~> 5.29" }
    github     = { source = "integrations/github", version = "~> 6.12" }
    random     = { source = "hashicorp/random" }
  }
}

resource "cloudflare_dns_record" "app" {
  zone_id = "<zone ID>"
  name    = "app.example.com"
  type    = "AAAA"
  content = "100::"
  proxied = true
  ttl     = 1
}

resource "random_password" "session" {
  length  = 48
  special = false
}

resource "github_actions_secret" "session" {
  repository  = "example" # this repository's name, without the owner
  secret_name = "SESSION_KEY"
  value       = random_password.session.result
}
```

## A deployment's own tunnel

Each deployment runs its own `cloudflared`. Its `infra/` owns the tunnel, the
tunnel's ingress, the DNS record and the token, and writes the token to wherever
the deployment reads it:

```hcl
resource "random_bytes" "tunnel_secret" { length = 32 }

resource "cloudflare_zero_trust_tunnel_cloudflared" "app" {
  account_id    = "<Cloudflare account ID>"
  name          = "app"
  config_src    = "cloudflare"
  tunnel_secret = random_bytes.tunnel_secret.base64
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "app" {
  account_id = "<Cloudflare account ID>"
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.app.id
  config = {
    ingress = [
      { hostname = "app.example.com", service = "http://127.0.0.1:8080" },
      { service = "http_status:404" },
    ]
  }
}

resource "cloudflare_dns_record" "app" {
  zone_id = "<zone ID>"
  name    = "app.example.com"
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.app.id}.cfargotunnel.com"
  proxied = true
  ttl     = 1
}

resource "github_actions_secret" "tunnel_token" {
  repository  = "example"
  secret_name = "TUNNEL_TOKEN"
  value = base64encode(jsonencode({
    a = "<Cloudflare account ID>"
    t = cloudflare_zero_trust_tunnel_cloudflared.app.id
    s = random_bytes.tunnel_secret.base64
  }))
}
```

Do not read the token with `data.cloudflare_zero_trust_tunnel_cloudflared_token`:
plans have no permission to read it, so every plan fails once the tunnel exists. A
new `tunnel_secret` changes the token; run the deployment again so `cloudflared`
gets it.

To take over an existing DNS record, add an `import` block
(`id = "<zone ID>/<record ID>"`). The scope prose must allow importing DNS records
in that zone: the scope gate refuses an import that the scope does not authorize.
Before the apply, the previous writer removes the record from its state without
destroying it, so the record has one writer.

## Test and production

Model environments in one stack, for example as one module per environment.
Each module gets its own names and records; resources that both use stay in the
root:

```hcl
resource "random_bytes" "tunnel_secret" { length = 32 }

resource "cloudflare_zero_trust_tunnel_cloudflared" "shared" {
  account_id    = "<Cloudflare account ID>"
  name          = "example"
  config_src    = "cloudflare"
  tunnel_secret = random_bytes.tunnel_secret.base64
}

module "test" {
  source   = "./env"
  name     = "test"
  hostname = "test.app.example.com"
  tunnel   = cloudflare_zero_trust_tunnel_cloudflared.shared.id
}

module "production" {
  source   = "./env"
  name     = "production"
  hostname = "app.example.com"
  tunnel   = cloudflare_zero_trust_tunnel_cloudflared.shared.id
}
```

`infra/env/` declares the per-environment resources, such as the DNS record for
`var.hostname`. A `for_each` over a map of environments works the same way. The
caller workflow still calls `infra.yml@v2` once: one plan covers both
environments, and the scope gate reviews them together.
