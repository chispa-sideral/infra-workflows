# Project credentials

A project owns the credentials its releases use. Its reviewed `infra/` root can
create them, for example a tunnel token, a scoped API token or a generated
application key. The reviewed root receives shared provider credentials during
preview and apply. Keep shared provider logins out of state, outputs and
delivery destinations. The two gates review source and plan effects for
attempts to persist or export those logins.

Delivery is ordinary CI and ordinary OpenTofu owned by the project. After
apply, `read-state` gives a project job the native state file, and the job
can use the outputs however the project needs. These are example destinations.

| Destination | How |
| --- | --- |
| GitHub Actions or environment secret | The root writes it with the `github` provider. See the [Cloudflare examples](cloudflare.md). |
| Encrypted output on the state branch | Declare the sensitive output under `exports` in `infra/scope.md`; `apply` commits `outputs/<repository-id>/<output>.sops.json` encrypted to the configured age recipients. See [exported sensitive outputs](../usage.md#exported-sensitive-outputs). |
| Odoo API key for the application | Declare it under `runtime_keys` and `exports`; `apply` has it minted and commits it encrypted like any export. See the [example](#example-an-odoo-api-key-for-an-application). |
| Encrypted file in the consumer repository | A project job extracts a sensitive output after apply and the project commits SOPS ciphertext. See the [SOPS example](#example-an-in-repo-sops-file). |
| A file on a host | Use [native OpenTofu delivery](#example-native-delivery-from-apply) or a [project-owned SSH job](#example-ssh-delivery-to-a-host). |
| The project's own secret manager | The root writes it with that manager's provider, under the project's own login passed as [project inputs](../adapters.md). |

When the root owns both the credential and its destination, prefer native
OpenTofu delivery during apply. Credentials managed independently of OpenTofu
can live as SOPS ciphertext committed in the repository. The project chooses
recipients, hosts, paths and file layout. The job-based examples remain
optional.

Use native provider configurations for all providers. Shared organization
providers use the tenant state repository's phase files
(`config/providers-{preview,apply}.sops.json`);
`components/workflow/infra_workflow/providers.py` skips any other
lockfile provider absent from them, leaving it without shared logins.
Request onboarding in your tenant state repository for an unlisted shared
provider. Reserve `project-inputs` (`INFRA_PROJECT_INPUTS`) for
project-exclusive secret inputs and project-only provider logins; see the
[adapter contract](../adapters.md#project-exclusive-secret-inputs).
[Credentials and state encryption](../machine-custody.md) describes state
custody.

An `odoo` stack has no stored login at all. It names an
[Odoo user](../usage.md#the-odoo-user-of-a-stack) by ID in the signed scope, and
each preview and apply job gets an API key of that user for that stack, which is
revoked when the job ends. Four limits remain: the reviewed resource definitions
run beside the live key, a preview's key can write in Odoo, whoever may sign the
scope chooses the user, and a user ID is valid for one database only. See
[the Odoo issuer](../broker.md#the-odoo-issuer). The key an application needs at
run time is a separate one; see the
[example](#example-an-odoo-api-key-for-an-application).

An `opentofu` stack that declares its
[Cloudflare permissions](../usage.md#the-cloudflare-permissions-of-a-stack) in the
signed scope has no stored Cloudflare login either: each preview and apply job
gets its own token, which is deleted when the job ends. An application that calls
Cloudflare at run time needs another token, which the project's `infra/` cannot
create with this one.

For workload federation, declare the project's workload identity and its
permissions with the native provider in `infra/`. They are
[the project's own](../intent.md#the-consumer-side), not a request to the tenant.
When the operator configures
an `oidc` profile for that provider in the state repository's phase file, the
provider uses the gated job's GitHub identity to authenticate preview or apply;
see [Provider logins and OIDC](../bootstrap.md#4-provider-logins-and-oidc).
That login and the identity behind it belong to the tenant, so the project does
not declare them. If the tenant has no login for the provider yet,
[request one](../capture.md#cloud-access-what-to-send-and-what-to-do-yourself).

## Example: native delivery from apply

The root encrypts the credential for the host's age recipient with a pinned
SOPS provider and installs only ciphertext on the host from a `terraform_data`
resource. The service decrypts it locally, as in the
[SSH example](#example-ssh-delivery-to-a-host). Add the pinned
`Meallia/sopsage` provider to the root's `required_providers` and commit its
lockfile entry. The example uses the session key from the
[Cloudflare example](cloudflare.md#dns-record-and-generated-application-secret).

```hcl
terraform {
  required_providers {
    sopsage = {
      source  = "Meallia/sopsage"
      version = "= 0.2.2"
    }
  }
}

locals {
  app_credential = sensitive(jsonencode({ SESSION_KEY = random_password.session.result }))
  app_delivery = {
    host      = "host.example.com"
    user      = "deploy"
    path      = "/srv/app/release.enc.json"
    recipient = "age1<host recipient>"
  }
}

resource "sopsage_encrypted_data" "app" {
  format          = "json"
  age_public_keys = [local.app_delivery.recipient]
  encrypted_regex = ".*"
  content         = local.app_credential
}

resource "terraform_data" "app_credentials" {
  triggers_replace = {
    credential = local.app_credential
    delivery   = local.app_delivery
  }

  connection {
    type     = "ssh"
    host     = local.app_delivery.host
    user     = local.app_delivery.user
    host_key = trimspace(file("${path.module}/hosts/app.pub"))
    agent    = false
  }

  provisioner "remote-exec" {
    inline = [sensitive(templatefile("${path.module}/install-credential.sh.tftpl", {
      target     = local.app_delivery.path
      ciphertext = sopsage_encrypted_data.app.encrypted
    }))]
  }
}
```

`infra/install-credential.sh.tftpl` stages the ciphertext beside the target,
checks its digest and renames it into place.

```sh
set -eu
umask 077
target='${target}'
expected='${sha256(ciphertext)}'

matches() {
    [ ! -L "$1" ] && [ -f "$1" ] &&
        [ "$(stat -c '%a:%u:%g' -- "$1")" = "444:$(id -u):$(id -g)" ] &&
        printf '%s  %s\n' "$expected" "$1" | sha256sum --check --status
}

matches "$target" && exit 0
staged=$(mktemp -p "$(dirname -- "$target")" .credential.XXXXXXXX)
trap 'rm -f -- "$staged"' EXIT
printf '%s' '${base64encode(ciphertext)}' | base64 -d > "$staged"
chmod 0444 -- "$staged"
matches "$staged"
mv -fT -- "$staged" "$target"
matches "$target"
```

- Pin the verified public key for the SSH server the runner actually reaches.
  The example assumes the target already admits the runner's SSH identity.
  Projects can supply their own login through native connection settings.
- For a credential committed as SOPS ciphertext, use
  `file("${path.module}/../secrets/app.sops.json")` as `ciphertext` and use the
  file digest to track changes. Include the file in the workflow's
  [reviewed paths](../usage.md#workflow-interface). Apply installs the
  ciphertext as-is.
- The signed scope prose says who may receive the credentials, for example this
  project's own hosts.
- The provisioner runs when OpenTofu creates or replaces the delivery record.
  A change to the credential or destination triggers delivery. A failed
  provisioner taints the record so the next apply retries it.

When the root takes over existing OpenTofu delivery records, keep their
resource addresses and `triggers_replace` values. Confirm the preview keeps
those records. Before apply, record the checksum of each installed file on
the host. If an installed file was sealed separately from the
committed ciphertext, have the install script also accept that recorded
checksum while the committed file is unchanged. After the apply, confirm that
state advanced, the delivery records kept their addresses and the host
checksums match the recorded values.

## Example: an in-repo SOPS file

This example publishes ciphertext through an artifact and PR. The project can
choose how to publish its file and when to release.

The reviewed root emits project credentials as one sensitive OpenTofu output.
After a successful apply, a job in the consumer's workflow reads that apply's
state with `read-state`, pipes the output into SOPS, and uploads only the
ciphertext. A maintainer commits the ciphertext as `secrets/release.enc.json`
through an ordinary PR. Release jobs decrypt it with the project's own age
identity.

The project owns this file, its recipients and its publication. Infra-workflows
does not write it. The file is ordinary SOPS JSON chosen by the project and is
unrelated to the encrypted state format on the `state` branch.

### Prerequisites

- The repository is [onboarded](../../CONSUMERS.md) and its workflow has the
  `prepare`, `infra` and `release` jobs shown there.
- `sops` 3.13.3 and `age` on the maintainer's machine. The jobs below install
  the pinned SOPS release. The commands were checked with OpenTofu 1.12,
  SOPS 3.13.3, age 1.3 and jq 1.8.
- The signed scope prose says who may receive this project's release
  credentials.

### 1. Emit the credentials as a sensitive output

Add the output to the root. This example reuses the tunnel and session key from
the [Cloudflare examples](cloudflare.md). Use top-level keys that are valid
environment variable names; release jobs receive them as variables.

```hcl
output "release_credentials" {
  sensitive = true
  value = {
    TUNNEL_TOKEN = base64encode(jsonencode({
      a = "<Cloudflare account ID>"
      t = cloudflare_zero_trust_tunnel_cloudflared.app.id
      s = random_bytes.tunnel_secret.base64
    }))
    SESSION_KEY = random_password.session.result
  }
}
```

The reusable workflow never exports a sensitive output as Actions output data.
The value stays in encrypted state until the project's own job reads it.

### 2. Choose the recipients

Create a release identity and keep a maintainer identity of your own. Run this
in a private directory and keep the release identity's backup in the project's
secret manager. Use classic X25519 keys: age 1.4 and later generate
post-quantum ones unless given `-pq=false` (age 1.2 and earlier has no such
flag; leave it out there).

```sh
umask 077
age-keygen -pq=false -o release.agekey
gh secret set RELEASE_SOPS_AGE_KEY --repo OWNER/REPO --env production < release.agekey
age-keygen -y release.agekey
age-keygen -y ~/.config/sops/age/keys.txt
rm release.agekey
```

The two `age-keygen -y` commands print the public recipients. Commit
`.sops.yaml` at the repository root with every recipient that may decrypt the
file:

```yaml
creation_rules:
  - path_regex: ^secrets/.*\.enc\.json$
    encrypted_regex: '.*'
    age: >-
      age1<release recipient>,
      age1<maintainer recipient>
```

The `production` environment must exist before `gh secret set --env` and
should allow only the admitted branch.

### 3. Extract and encrypt after apply

Add this job to the workflow beside `release`. It runs only after an apply
succeeded and reads the exact state commit that the apply published. When the
committed file already holds the same values, it uploads nothing.

```yaml
  credentials:
    needs: [prepare, infra]
    if: github.event_name == 'push' && needs.infra.result == 'success' && needs.infra.outputs.state-commit != ''
    runs-on: ubuntu-24.04
    environment: production
    permissions: {contents: read, id-token: write}
    outputs:
      pending: ${{ steps.encrypt.outputs.pending }}
    steps:
      - id: state
        uses: chispa-sideral/infra-workflows/.github/actions/read-state@v2
        with:
          broker: ${{ vars.INFRA_BROKER }}
          age-key: ${{ secrets.INFRA_STATE_AGE_KEY }}
          commit: ${{ needs.infra.outputs.state-commit }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with: {persist-credentials: false}
      - uses: opentofu/setup-opentofu@a1320f892987e89d278cc92dc5adc984fb93aca4 # v2
        with: {tofu_version: 1.12.5, tofu_wrapper: false}
      - name: Install SOPS
        run: |
          install -d "$RUNNER_TEMP/bin"
          curl -fsSLo "$RUNNER_TEMP/bin/sops" https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64
          echo "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b  $RUNNER_TEMP/bin/sops" | sha256sum -c -
          chmod 755 "$RUNNER_TEMP/bin/sops"
          echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
      - id: encrypt
        env:
          STATE: ${{ steps.state.outputs.path }}
          SOPS_AGE_KEY: ${{ secrets.RELEASE_SOPS_AGE_KEY }}
        run: |
          set -euo pipefail
          umask 077
          current() { tofu -chdir=infra output -state="$STATE" -json release_credentials; }
          digest() { jq -cS . | sha256sum; }
          if [ -f secrets/release.enc.json ]; then
            desired=$(current | digest)
            committed=$(sops decrypt secrets/release.enc.json | digest)
            if [ "$desired" = "$committed" ]; then
              echo "pending=false" >> "$GITHUB_OUTPUT"
              exit 0
            fi
          fi
          out="$RUNNER_TEMP/credentials"
          mkdir "$out"
          current | sops encrypt --filename-override secrets/release.enc.json \
            --input-type json --output-type json /dev/stdin > "$out/partial"
          test "$(sops filestatus "$out/partial")" = '{"encrypted":true}'
          mv "$out/partial" "$out/release.enc.json"
          echo "pending=true" >> "$GITHUB_OUTPUT"
      - if: steps.encrypt.outputs.pending == 'true'
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7
        with:
          name: release-credentials
          path: ${{ runner.temp }}/credentials/release.enc.json
          if-no-files-found: error
          retention-days: 7
```

The state file stays in the reader's job workspace. The export step streams
plaintext through pipes and writes only ciphertext. `--filename-override`
applies the `.sops.yaml` rule for the destination path. A failed export stops
the job before upload. Keep shell tracing off and upload only
`release.enc.json`.

### 4. Commit the ciphertext

Download the artifact from the run and replace the file in one step on a
branch. Use the run ID from the latest successful apply that changed the
credentials.

```sh
dir=$(mktemp -d)
gh run download RUN_ID --repo OWNER/REPO --name release-credentials --dir "$dir"
test "$(sops filestatus "$dir/release.enc.json")" = '{"encrypted":true}'
git fetch origin main
git switch -c update-release-credentials origin/main
mkdir -p secrets
install -m 644 "$dir/release.enc.json" secrets/release.enc.json
jq -r '.sops.age[].recipient' secrets/release.enc.json
```

Compare the printed recipients with `.sops.yaml` before committing:

```sh
git add secrets/release.enc.json
git commit -m "Update encrypted release credentials"
git push -u origin update-release-credentials
gh pr create --fill
rm -r -- "$dir"
```

In review, the diff contains `ENC[...]` values and SOPS metadata. A maintainer
can confirm the keys without printing values:

```sh
sops decrypt secrets/release.enc.json | jq -r 'keys[]'
```

The PR does not change `infra/`, so it does not start an infrastructure run.
Its merge starts an ordinary release with the new file. A project can instead
commit from its own workflow with a token it owns, or skip the repository
file and use the [SSH example](#example-ssh-delivery-to-a-host).

### 5. Decrypt in release jobs

Add `credentials` to the release job's dependencies. Defer the release when
an apply produced a new credential file. The push that merges the ciphertext
then runs the release as usual.

```yaml
    needs: [prepare, infra, credentials]
    if: >-
      !cancelled() && github.event_name == 'push'
      && needs.prepare.result == 'success'
      && (needs.infra.result == 'skipped'
          || (needs.infra.result == 'success' && needs.credentials.result == 'success'
              && needs.credentials.outputs.pending == 'false'))
```

Install SOPS with the same step as in the extraction job. Run the command that
needs the credentials through `sops exec-env`. It passes each top-level key as
an environment variable to that one process and writes no file.

```yaml
      - name: Deploy
        env:
          SOPS_AGE_KEY: ${{ secrets.RELEASE_SOPS_AGE_KEY }}
        run: sops exec-env secrets/release.enc.json './scripts/deploy'
```

Actions does not mask values that SOPS decrypts. The deploy command must not
print them. Give the release job the `production` environment so it can read
`RELEASE_SOPS_AGE_KEY`.

### Rotation and recipient changes

Change the source of a credential in `infra/` to rotate it, then repeat steps 3
and 4. Between apply and the ciphertext merge, ordinary releases still read
the previous file. Keep the old credential valid through that interval or
schedule the rotation between releases. After adding a recipient to
`.sops.yaml`, run `sops updatekeys
secrets/release.enc.json` with an existing identity and commit the result.
Removing a recipient does not revoke its access to earlier commits; rotate the
credentials when a recipient should lose access.

## Example: SSH delivery to a host

A project job can encrypt the same sensitive output for the target host's age
recipient and install it there with OpenSSH. The service decrypts the file
locally with the host's age identity.

### Prerequisites

- The root emits `release_credentials` as in
  [step 1 of the SOPS example](#1-emit-the-credentials-as-a-sensitive-output),
  and the signed scope prose says the target host may receive the credentials.
- A project-owned login on the host with access to the target directory.
  This example uses a dedicated `deploy` account to install the file to
  `/srv/app` and run the service.

### 1. Set up the host identity, login and host key

On the host, create the delivery directory and an age identity for the service
account, a classic X25519 one (`-pq=false`; leave the flag out on age 1.2 or
earlier). Print the recipient and host key fingerprint.

```sh
sudo install -d -o deploy -g deploy -m 700 /etc/app /srv/app
sudo -u deploy age-keygen -pq=false -o /etc/app/host.agekey
sudo -u deploy age-keygen -y /etc/app/host.agekey
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

On a maintainer's machine, in a private directory, create the project's login
key and scan the host key.

```sh
umask 077
ssh-keygen -t ed25519 -N '' -C deploy-OWNER-REPO -f deploy_key
ssh-keyscan -t ed25519 host.example.com > known_hosts
ssh-keygen -lf known_hosts
```

Compare the scanned fingerprint with the one the host printed. After it
matches, store the key, the known-hosts entry and the age recipient.

```sh
gh secret set DEPLOY_SSH_KEY --repo OWNER/REPO --env production < deploy_key
gh variable set DEPLOY_KNOWN_HOSTS --repo OWNER/REPO --env production < known_hosts
gh variable set HOST_AGE_RECIPIENT --repo OWNER/REPO --env production --body 'age1<host recipient>'
rm deploy_key known_hosts
```

Add `deploy_key.pub` to the `deploy` user's `authorized_keys` on the host.

### 2. Encrypt and install after apply

Add this job beside `release`. It reads the exact state commit the apply
published, writes only ciphertext to disk, uploads it to a staging name in the
target directory and renames it into place once the transfer succeeded.

```yaml
  deliver:
    needs: [prepare, infra]
    if: github.event_name == 'push' && needs.infra.result == 'success' && needs.infra.outputs.state-commit != ''
    runs-on: ubuntu-24.04
    environment: production
    permissions: {contents: read, id-token: write}
    steps:
      - id: state
        uses: chispa-sideral/infra-workflows/.github/actions/read-state@v2
        with:
          broker: ${{ vars.INFRA_BROKER }}
          age-key: ${{ secrets.INFRA_STATE_AGE_KEY }}
          commit: ${{ needs.infra.outputs.state-commit }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with: {persist-credentials: false}
      - uses: opentofu/setup-opentofu@a1320f892987e89d278cc92dc5adc984fb93aca4 # v2
        with: {tofu_version: 1.12.5, tofu_wrapper: false}
      # Install SOPS with the same step as in the SOPS example.
      - env:
          STATE: ${{ steps.state.outputs.path }}
          HOST_AGE_RECIPIENT: ${{ vars.HOST_AGE_RECIPIENT }}
          DEPLOY_SSH_KEY: ${{ secrets.DEPLOY_SSH_KEY }}
          DEPLOY_KNOWN_HOSTS: ${{ vars.DEPLOY_KNOWN_HOSTS }}
        run: |
          set -euo pipefail
          umask 077
          dir=$(mktemp -d "$RUNNER_TEMP/deliver.XXXXXXXX")
          trap 'rm -rf -- "$dir"' EXIT
          printf '%s\n' "$DEPLOY_SSH_KEY" > "$dir/key"
          printf '%s\n' "$DEPLOY_KNOWN_HOSTS" > "$dir/known_hosts"
          tofu -chdir=infra output -state="$STATE" -json release_credentials \
            | sops --config /dev/null encrypt --age "$HOST_AGE_RECIPIENT" \
                --encrypted-regex '.*' --input-type json --output-type json /dev/stdin > "$dir/release.enc.json"
          test "$(sops filestatus "$dir/release.enc.json")" = '{"encrypted":true}'
          opts=(-i "$dir/key" -o IdentitiesOnly=yes -o BatchMode=yes
                -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts"
                -o GlobalKnownHostsFile=/dev/null)
          host=deploy@host.example.com
          stage="/srv/app/.release.enc.json.$GITHUB_RUN_ID.$GITHUB_RUN_ATTEMPT"
          scp "${opts[@]}" "$dir/release.enc.json" "$host:$stage"
          ssh "${opts[@]}" "$host" "mv -f -- '$stage' /srv/app/release.enc.json"
```

The stored `known_hosts` pins the verified key. Each run stages its own file
beside the destination, so `mv` installs it atomically after a successful
transfer. Keep shell tracing off. If the project's release uses this file, it
can depend on `deliver`.

The service can start with the decrypted values in its process environment.

```sh
SOPS_AGE_KEY_FILE=/etc/app/host.agekey \
  sops exec-env /srv/app/release.enc.json '/srv/app/start'
```

Rotate by changing the credential's source in `infra/`; the next apply
delivers the new file. Rotate the login key by replacing `DEPLOY_SSH_KEY` and
the `authorized_keys` entry together, and update `DEPLOY_KNOWN_HOSTS` only
after verifying the new host key fingerprint on the host.

## Example: an Odoo API key for an application

An application on a host calls Odoo as a user of its own. The project declares the
key in its signed scope, `apply` has it minted, and only the host and, when the
tenant configures one, its recovery recipient can read it.
Nobody creates or copies the key by hand.

### Prerequisites

- The tenant administrator has set up [Odoo job keys](../bootstrap.md#odoo-job-keys).
- The repository has an [`odoo` stack](../adapters.md#the-odoo-adapter).
- The application's user exists in Odoo with the rights the application needs. Its
  numeric ID is in the user's URL; this example uses `57`.
- `sops` and `jq` on the host, and a read-only credential there for the state
  repository.

### 1. Create the recipient

On the host, create a classic X25519 age identity for the service account and
print its public recipient (`-pq=false`; leave the flag out on age 1.2 or
earlier):

```sh
sudo install -d -o deploy -g deploy -m 700 /etc/app /srv/app
sudo -u deploy age-keygen -pq=false -o /etc/app/host.agekey
sudo -u deploy age-keygen -y /etc/app/host.agekey
```

### 2. Declare the key

Name the key in `infra/scope.md`, once with its user and once with its recipient:

```yaml
stacks:
  - id: erp
    adapter: odoo
    path: infra/erp
    odoo_user: 34
    runtime_keys:
      app_odoo: 57  # the user the application runs as
exports:
  app_odoo: [age1<host recipient>]
```

[Sign the scope](../usage.md#signed-scope) and open a PR. Its preview lists
`runtime_keys.app_odoo` with user `57` and the recipients, and mints nothing. After
the merge, `apply` commits the encrypted key as
`outputs/<repository-id>/app_odoo.sops.json` on the `state` branch. Later runs leave
it alone.

### 3. Read the key

Fetch the file to the host. It is ciphertext, so its copy needs no protection:

```sh
gh api -H 'Accept: application/vnd.github.raw' \
  'repos/OWNER/infra-state/contents/outputs/REPOSITORY_ID/app_odoo.sops.json?ref=state' \
  > /srv/app/app_odoo.sops.json
```

The decrypted value is a JSON string, which `jq -r .` unquotes. Start the
application with the key in its environment:

```sh
key=$(SOPS_AGE_KEY_FILE=/etc/app/host.agekey \
  sops decrypt --output-type binary /srv/app/app_odoo.sops.json | jq -r .)
ODOO_API_KEY=$key exec /srv/app/start
```

Odoo accepts the key wherever its external API takes the user's password:

```python
import os
import xmlrpc.client

url, database, login = "https://ODOO_HOST", "ODOO_DATABASE", "APPLICATION_LOGIN"
key = os.environ["ODOO_API_KEY"]
user = xmlrpc.client.ServerProxy(url + "/xmlrpc/2/common").authenticate(database, login, key, {})
odoo = xmlrpc.client.ServerProxy(url + "/xmlrpc/2/object")
print(odoo.execute_kw(database, user, key, "res.partner", "search_count", [[]]))
```

The key does not expire. [Runtime keys](../usage.md#runtime-keys) says what a changed
user or recipient does, and what stays valid in Odoo.
