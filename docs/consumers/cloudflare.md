# Cloudflare infrastructure examples

Use these examples in the consumer's reviewed `infra/` root. Follow the
[adoption guide](../../CONSUMERS.md) to declare providers, commit the lockfile,
and sign your scope.

## The stack's Cloudflare login

Use the provider and lock it; there is nothing to declare. The job's login arrives
in `CLOUDFLARE_API_TOKEN`, so leave `api_token` out of the provider block. Where the
tenant has [issued logins](../usage.md#the-cloudflare-login-of-a-stack), that is a
token created for the job and deleted when it ends, which can read in a preview and
write in an apply. Otherwise it is the tenant's shared login.

Either covers the tenant's whole account, so the limits are yours to write in the
scope's prose: which zones, which kinds of record, what may be imported, replaced
or destroyed.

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

## Zones of another organization

A project that also manages DNS for another tenant of the same broker uses one
provider alias per tenant:

```hcl
variable "cloudflare_api_token_789" {
  type      = string
  ephemeral = true
  sensitive = true
}

provider "cloudflare" {
  alias     = "partner"
  api_token = var.cloudflare_api_token_789
}

resource "cloudflare_dns_record" "partner_app" {
  provider = cloudflare.partner
  zone_id  = "<zone ID in the partner's account>"
  name     = "app.partner.example"
  type     = "CNAME"
  content  = "app.example.com"
  proxied  = true
  ttl      = 1
}
```

`789` is the partner's numeric GitHub owner ID. The partner has
[the Cloudflare issuer](../bootstrap.md#cloudflare-job-tokens) set up once and signs
[an endorsement](../usage.md#another-tenants-cloudflare-account) of the scope, whose
prose has to cover the change, for example: "In the account of tenant 789
(partner), only DNS records of `app.partner.example`."

Before removing an alias, apply once with its resources removed and the alias and
its variable still there: OpenTofu needs the login to destroy them.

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
