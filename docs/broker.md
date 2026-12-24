# Token broker

The broker is a small Cloud Run service
([`components/broker`](../components/broker/infra_broker/service.py)) that an
operator runs once for every tenant it serves. It is its own component: it
shares no code with the workflow, and its image contains nothing else. A job proves who it is with
its GitHub Actions OIDC token and receives the short-lived credentials it is
entitled to. No tenant, organization or repository stores a static bootstrap
credential.

The broker itself holds no secret:

- GitHub App private keys are imported into Cloud KMS and never leave it. The
  broker asks KMS to sign each App JWT.
- Age identities are stored wrapped by a per-tenant KMS key in the tenant's own
  state repository, in [`config/keys.json`](#tenant-key-registry).
- One private Cloud Storage bucket records which job executions have already
  bootstrapped. There is no database.

## Endpoints

Callers of the two `POST` endpoints send `Authorization: Bearer <Google ID token>`, which Cloud Run checks
before the container starts, and the raw GitHub OIDC token in
`X-GitHub-OIDC-Token`, which the broker verifies itself: `RS256` signature
against GitHub's published keys, issuer, the broker's own audience, and the
`exp`, `nbf` and `iat` times. The tenant is selected by the verified
`repository_owner_id` and `repository_id` claims only.

| Endpoint | Caller | Also required | Returns |
| --- | --- | --- | --- |
| `POST /v1/bootstrap` | A job of `infra.yml` | `job_workflow_ref` exactly the configured `workflow_ref`; `runner_environment` `github-hosted` unless the tenant opts in to self-hosted runners; `event_name` `push`, `workflow_dispatch`, `schedule` or `pull_request`; no environment, `machines-planner` or `machines-executor`; an unused `check_run_id` | `state_repository`, `config_commit`, `state_token`, `config_age_key`, and for the planner and executor `state_age_key` |
| `POST /v1/state-reader` | [`read-state`](../.github/actions/read-state/action.yml) in a consumer's own job | The job is not one of `infra.yml` | `state_repository` and a `state_token` with `contents: read`; no age identity |

Both endpoints release nothing unless the tenant's
[key registry](#tenant-key-registry) lists the calling repository.

What `/v1/bootstrap` releases depends on the job's verified environment:

| Job | State token | `config_age_key` | `state_age_key` | GitHub provider token |
| --- | --- | --- | --- | --- |
| `trust-gate`, `scope-gate`, `failure-diagnostics` (no environment) | `contents: read` | yes | no | no |
| `plans-preview` (`machines-planner`) | `contents: read` | yes | yes | read, when asked |
| `apply` (`machines-executor`, never a pull request) | `contents: write` | yes | yes | write, when asked |

The request body is `{}` or `{"github_provider": true|false}`, and nothing
else. `true` says the job's reviewed lockfile uses `integrations/github`; the
workflow sends `false` otherwise. It cannot widen anything. The token is for
the calling repository alone, never for the state repository, and carries
`Secrets`, `Environments` and `Administration`, plus the
[optional permissions](bootstrap.md#github-provider-optional-permissions) the
tenant lists in `config/settings.json`.

Each job execution bootstraps once. Before signing or unwrapping anything the
broker creates the zero-byte object `leases/<owner_id>/<check_run_id>` with
`ifGenerationMatch=0`; a second request for the same job execution, from
anywhere, gets `409`. A lease is never released, so a bootstrap that fails
after taking it needs the workflow run re-run.

### Health check

`GET /health` answers `200` with `Content-Type: application/json`,
`Cache-Control: no-store` and the body `{"status":"ok"}`, for post-deploy
checks and monitoring. Any other method on it answers `404`. The broker writes no
log line of its own for a `200`; Cloud Run still records its request log.

The broker asks for no `X-GitHub-OIDC-Token` here, but Cloud Run still requires
a Google ID token from a principal holding `run.routes.invoke`
(`--no-allow-unauthenticated`); never grant `allUsers` to expose it. The service's
`roles/run.invoker` list is not the whole set: roles inherited from the project,
folder or organization can carry that permission too, so review those grants. The
check is shallow: it calls neither KMS,
Cloud Storage, GitHub nor its key endpoint, so `200` says only that the process
is serving, which it does after `BROKER_CONFIG` passes validation. It does not
say that a bootstrap would succeed.

Do not configure a Cloud Run liveness probe on it. The broker has 8 worker
threads, and each request blocks its thread on upstream calls. When all are
busy a probe waits behind them, and a failed probe makes Cloud Run kill the
instance (`SIGKILL`). A bootstrap killed after taking its lease cannot be
retried: the workflow run has to be re-run.

Refusals answer `{"error": "<category>"}` from a fixed list. The service logs
the path, status, category and the verified owner, repository and check-run
IDs, and never a token, key, request body or exception text.

## Configuration

`BROKER_CONFIG` is one JSON value, set on the service. It contains identifiers
and no secret, and the service does not start when it is invalid.

```json
{
  "audience": "BROKER_AUDIENCE",
  "workflow_ref": "OWNER/infra-workflows/.github/workflows/infra.yml@refs/tags/v2",
  "lease_bucket": "LEASE_BUCKET",
  "tenants": {
    "REPOSITORY_OWNER_ID": {
      "state_repository": "OWNER/infra-state",
      "kms_key": "projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/TENANT_KEY",
      "state_app": {
        "client_id": "STATE_APP_CLIENT_ID",
        "kms_key_version": "projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/STATE_APP_KEY/cryptoKeyVersions/1"
      },
      "provider_app": {
        "client_id": "PROVIDER_APP_CLIENT_ID",
        "kms_key_version": "projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/PROVIDER_APP_KEY/cryptoKeyVersions/1"
      },
      "self_hosted_runners": false
    }
  }
}
```

| Field | Meaning |
| --- | --- |
| `audience` | The `aud` a job requests for the broker. Use a value no other relying party accepts. |
| `workflow_ref` | The one workflow ref that may bootstrap: exactly `<owner>/<repo>/.github/workflows/infra.yml@refs/tags/<tag>`. A single tag, never a pattern or a list. Production uses `@refs/tags/v2`; a [staging broker](#staging) uses `@refs/tags/v2-rc`. |
| `lease_bucket` | The private bucket for leases. |
| `tenants` | Keyed by GitHub owner ID. A key `OWNER_ID/REPOSITORY_ID` overrides the owner's entry for that one repository, for an owner with several state repositories. |
| `state_repository` | The tenant's state repository. |
| `kms_key` | The tenant's symmetric `ENCRYPT_DECRYPT` key that wraps its age identities. |
| `state_app` | The State App: installed only on the state repository, `Contents: Read & Write`. |
| `provider_app` | Optional. The Org Provider App: installed on consumer repositories, never on the state repository. |
| `self_hosted_runners` | Optional, default `false`. See [custom runners](bootstrap.md#5-optional-custom-runners). |

An owner entry selects the state repository and Apps. It admits no repository
by itself; the key registry does.

## Tenant key registry

`config/keys.json` on the state repository's protected `main` branch is both
the admission list and the store of wrapped age identities:

```json
{
  "config": "BASE64_KMS_CIPHERTEXT",
  "repositories": {
    "REPOSITORY_ID": "BASE64_KMS_CIPHERTEXT"
  }
}
```

Each ciphertext is a small JSON document encrypted with the tenant's `kms_key`
and the additional authenticated data `<owner_id>:<state_repository>`:

| Entry | Plaintext |
| --- | --- |
| `config` | `{"purpose": "config", "age_key": "AGE-SECRET-KEY-1..."}` |
| `repositories.<id>` | `{"purpose": "state", "repository_id": "<id>", "age_key": "AGE-SECRET-KEY-1..."}`, optionally with `"previous_age_key"` during a [rotation](#rotate-keys) |

Being listed under `repositories` is what admits a repository: it is enough
for `/v1/state-reader` and for the jobs that receive only the config identity.
When a job is due an identity, the broker unwraps the entry and refuses a
plaintext that names another purpose or repository, so an entry copied into
another slot never releases the identity it wraps. Wrap an entry where the
plaintext identity is generated, without writing the identity to disk:

```sh
printf '%s' "OWNER_ID:OWNER/infra-state" > aad
age-keygen | grep AGE-SECRET-KEY \
  | jq -Rc '{purpose: "state", repository_id: "REPOSITORY_ID", age_key: .}' \
  | gcloud kms encrypt --key TENANT_KEY --keyring RING --location LOCATION \
      --additional-authenticated-data-file aad \
      --plaintext-file - --ciphertext-file - | base64 -w0
```

The additional authenticated data is the exact bytes of
`<owner_id>:<state_repository>` with no trailing newline.

To learn the public recipient, generate the identity into a variable first and
run `age-keygen -y` on it before wrapping. The config identity's recipient goes
into the state repository's `.sops.yaml`; a repository's state recipient is
derived by the workflow and needs no configuration.

The broker reads the registry and `config/settings.json` from one commit of
`main`, resolved once per request, and returns that commit as `config_commit`.
The trust gate pins it, and a later job of the same run that is served another
commit fails with "tenant configuration changed since the trust gate; re-run
all jobs".

## Deploy

Deploying and repairing the broker uses the operator's own Google Cloud access.
Do not make it depend on an `infra.yml` run: that run needs the broker. The
operator's deployment configuration, with its project and account identifiers,
lives in the operator's private repository; this public repository holds only
the service, its image build and this contract.

1. **Project and APIs.** In the broker's project enable `run.googleapis.com`,
   `cloudkms.googleapis.com`, `storage.googleapis.com`,
   `iamcredentials.googleapis.com` and `sts.googleapis.com`.
2. **KMS.** Create one key ring. For each tenant create a symmetric
   `ENCRYPT_DECRYPT` key. For each GitHub App create an `ASYMMETRIC_SIGN` key
   with algorithm `RSA_SIGN_PKCS1_2048_SHA256` and
   [import](https://cloud.google.com/kms/docs/key-import) a private key
   generated for this purpose in the App's settings. GitHub downloads the key
   as PKCS#1 PEM; KMS imports PKCS#8 DER:
   ```sh
   openssl pkcs8 -topk8 -nocrypt -inform PEM -outform DER -in app.private-key.pem -out app.pkcs8.der
   ```
   Delete both files after the import. An App can have several private keys:
   delete its other keys in its GitHub settings once nothing uses them, so KMS
   holds the only one. A tenant that is migrating from `v1` keeps the key `v1`
   uses until its last caller has moved.
3. **Lease bucket.** Create a private bucket with uniform bucket-level access,
   public access prevention and a lifecycle rule that deletes objects one day
   after creation. GitHub's tokens expire within minutes, so a deleted lease
   cannot be replayed.
4. **Two service accounts.**
   - The *runtime* account runs the service. Grant it `roles/cloudkms.signer` on
     the App keys, `roles/cloudkms.cryptoKeyDecrypter` on the tenant keys, and
     on the lease bucket both `roles/storage.objectCreator` and
     `roles/storage.objectViewer`. With create permission alone, Cloud Storage
     answers a second request for an existing lease with `403` instead of
     `412`, and the broker reports an upstream failure (`502`) where it should
     report the replay (`409`). It needs nothing else.
   - The *invoker* account holds `roles/run.invoker` on the service and nothing
     else. Keeping it separate means a federated caller that may impersonate it
     can call the service and cannot reach KMS or the bucket.
5. **Workload identity federation for callers.** Create a pool used only for
   callers of the broker and, in it, a GitHub OIDC provider for issuer
   `https://token.actions.githubusercontent.com`. Do not pass
   `--allowed-audiences`: the workflow requests Google's default audience,
   `https://iam.googleapis.com/` followed by the provider's resource name. Use
   the attribute mapping
   `google.subject=assertion.repository_id,attribute.repository_owner_id=assertion.repository_owner_id`
   (a subject is limited to 127 bytes, which a repository ID always fits) and
   an attribute condition that admits only the tenants' owner IDs, such as
   `assertion.repository_owner_id in ['OWNER_ID']`. Grant
   `roles/iam.serviceAccountOpenIdTokenCreator` on the invoker account to
   `principalSet://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/attribute.repository_owner_id/OWNER_ID`
   for each tenant owner ID, and to no wider set. Requests from any other owner
   are rejected at Google's edge before the container starts.

   If the operator deploys the broker from a pipeline, give that deployer its
   own pool and identity. The callers' pool must never be able to act as the
   deployer, and the deployer needs no access to the tenants' KMS keys.
6. **Image.** Each `broker-vMAJOR.MINOR.PATCH` tag of this repository
   publishes `ghcr.io/chispa-sideral/infra-workflows-broker` with a build
   provenance attestation, using only the workflow's own token
   ([`broker-image.yml`](../.github/workflows/broker-image.yml)). A release
   candidate is tagged `broker-vMAJOR.MINOR.PATCH-rc.N` and published as image
   tag `MAJOR.MINOR.PATCH-rc.N`, so trying a candidate on staging does not use
   up the final version's tag. No other tag name publishes. Deploy the digest
   that run reports, never a tag, after verifying it:
   ```sh
   gh attestation verify oci://ghcr.io/chispa-sideral/infra-workflows-broker@sha256:DIGEST \
     --repo chispa-sideral/infra-workflows
   ```
   The first publish creates the package as private. Make it public once in
   the package's settings and confirm that an anonymous `docker pull` by digest
   works before relying on it. Cloud Run deploys a public GitHub Container
   Registry image directly, so give it the `ghcr.io/...@sha256:DIGEST`
   reference. Pulling through an Artifact Registry remote repository for
   `ghcr.io`, or copying the image there by digest, is optional; it can
   improve deployment availability. To build the image yourself instead:
   `docker build components/broker`.
7. **Service.** Create the Cloud Run service with these settings:

   | Setting | Value |
   | --- | --- |
   | Authentication | Required (`--no-allow-unauthenticated`); the IAM policy lists exactly two `roles/run.invoker` members, the invoker account and the [Cloud Monitoring service agent](#monitor-the-service), and never `allUsers` |
   | Service account | The runtime account |
   | Image | The published image by digest |
   | Environment | `BROKER_CONFIG` set to the [configuration](#configuration) JSON |
   | Minimum instances | `0` |
   | Maximum instances | `3` to `5`. Correctness does not depend on anything an instance holds (leases are in the bucket; an instance only caches GitHub's keys and its own access token), so several instances are safe, and they absorb bursts beyond one instance's concurrency |
   | Concurrency | `8` per instance, matching the service's worker threads |
   | Request timeout | `60` seconds |
   | Ingress | All; callers are GitHub-hosted runners |
   | Liveness probe | None; see [health check](#health-check) |

   Check the result with `gcloud run services get-iam-policy`.

### Monitor the service

- **Uptime check.** Create a Cloud Monitoring HTTPS uptime check for
  `GET /health` with Service Agent Authentication. Its requests carry an ID
  token of
  `service-PROJECT_NUMBER@gcp-sa-monitoring-notification.iam.gserviceaccount.com`,
  where `PROJECT_NUMBER` is the monitoring project's. Grant that agent
  `roles/run.invoker` on the broker service only. IAM does not limit it to
  `/health`; the `POST` endpoints still require a valid GitHub OIDC token.
  Each check can start an instance, but the minimum stays `0`.
- **5xx alerting.** Create a log-based alert on the service's request logs for
  `httpRequest.status>=500`. It covers upstream failures (`502`) and internal
  errors (`500`), and errors Cloud Run answers itself.

### Publish the broker location

A caller passes the broker's location to `infra.yml` and `read-state`, but must
not be able to choose it: a broker decides which state repository and scope
signers a job uses. The workflow release therefore pins the SHA-256 of the
exact location value and refuses any other before requesting a token. This
also keeps the operator's cloud identifiers out of this public repository.

1. Fix the service URL first, because the digest covers it. Cloud Run's
   deterministic URL, `https://SERVICE-PROJECT_NUMBER.REGION.run.app`, is known
   before the first deployment and does not change with revisions.
2. Compose the value as one line of JSON. `workload_identity_provider` uses the
   numeric project number, not the project ID:
   ```json
   {"url":"https://BROKER_HOST","audience":"BROKER_AUDIENCE","workload_identity_provider":"projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER","service_account":"INVOKER_SERVICE_ACCOUNT_EMAIL","nonce":"AT_LEAST_32_RANDOM_CHARACTERS"}
   ```
   `nonce` makes the digest useless for guessing the other fields.
3. Store it as the `INFRA_BROKER` variable of each tenant organization, or of
   each repository on a personal account. It is not a secret.
4. Add its digest to `TRUSTED_BROKERS` in
   [`broker_client.py`](../components/workflow/infra_workflow/broker_client.py)
   under the workflow ref that may use it, and release:
   ```sh
   printf '%s' "$INFRA_BROKER" | sha256sum
   ```
   The digest covers the exact bytes, so a changed space or a trailing newline
   in the variable is a different value. Keep the previous digest listed while
   callers move to a new location.

`TRUSTED_BROKERS` is keyed by workflow ref: `refs/tags/v2-rc` lists the staging
broker and `refs/tags/v2` the production one. A managed job accepts only a
broker listed for the exact ref its workflow was called at, so a production
run cannot be pointed at the staging broker, nor a staging run at the
production one, and a ref that is not listed trusts none. `read-state` runs in
a consumer's own job at any ref and accepts every listed broker. Until a digest
is committed under a ref, managed jobs at that ref fail at bootstrap.

### Staging

Prove a release on a staging broker before production trusts it.

- **A separate deployment.** The staging broker has its own service, location,
  audience, runtime and invoker accounts, lease bucket and KMS keys. Its
  `workflow_ref` is `...infra.yml@refs/tags/v2-rc`.
- **Test tenants only.** Its configuration lists only test tenants, each with
  its own state repository, Apps and age identities. It never holds a
  production tenant entry and its runtime account has no access to production
  KMS keys: a staging broker that could sign for or unwrap production keys
  would release them to any admitted `v2-rc` job. Whoever deploys one
  environment has no access to the other.
- **Protected tags.** `v2-rc` and `v2` are both covered by tag rulesets, as is
  the `broker-v*` namespace. Production provider and Tailscale trust stays
  bound to exactly `infra.yml@refs/tags/v2`, so a job called at `v2-rc` gets no
  production cloud credential whatever a broker releases.

With the staging digest committed under `refs/tags/v2-rc` and `v2-rc` pointing
at the candidate, run a test tenant's repository through it and confirm what
the tests cannot:

- a managed run completes, so GitHub's token carries `check_run_id` in a form
  the broker accepts;
- **Re-run all jobs** bootstraps again, so a re-run job gets a new
  `check_run_id`, and a deliberate second bootstrap of one job is answered
  `409`, which also confirms the bucket roles;
- a job that calls `read-state` directly from the test repository's own
  workflow gets its read token, so an ordinary job's token passes
  `/v1/state-reader`.

Then commit the production digest under `refs/tags/v2` and move `v2`.

## Onboard a tenant or repository

- **Tenant:** create its Apps and state repository as in
  [operator setup](bootstrap.md), import the App keys, create its KMS key, add
  its entry to `BROKER_CONFIG`, add its owner ID to both the federation
  provider's attribute condition and the grant on the invoker account, and
  commit `config/keys.json` with the wrapped config identity.
- **Repository:** the tenant administrator adds the repository's ID with a
  newly wrapped state identity under `repositories` in `config/keys.json`. This
  applies to the state repository itself when it carries its own `infra/`.
  Removing the entry removes the repository's access to both endpoints.

## Rotate keys

- **A repository's state identity:** wrap a new identity with the old one as
  `previous_age_key` and commit the entry. Jobs then decrypt with either and
  encrypt only to the new one. The next `apply` of that repository republishes
  its state, and its exports that use the default recipients, for the new
  recipient. Then commit the entry again without `previous_age_key`. Let
  running workflow runs finish first: a saved plan is encrypted with a key
  derived from the current identity.
- **The config identity:** with an identity that can already decrypt (normally
  the off-host recovery identity), add the new recipient to `.sops.yaml`,
  remove the old one, and for each `config/*.sops.json` run `sops updatekeys`
  and `sops rotate --in-place`. Commit those files and the newly wrapped
  `config` entry of `config/keys.json` together, then rotate the credentials
  the files contain if the old identity is no longer trusted.
- **A GitHub App key:** generate a new private key for the App, import it as a
  new KMS key version, point `kms_key_version` at it, redeploy, then delete the
  old key at GitHub and destroy the old KMS key version.

## Break-glass recovery

A tenant that sets `recovery_recipient` can recover its data without the
broker. The setting is optional in `config/settings.json`, so check it before
relying on this section: a tenant without it depends on Cloud KMS and on each
project's own identity, and a self-managed state repository that passes no
`project-age-recipient` then has no other identity at all.

- **The broker is unavailable.** Managed jobs fail at bootstrap and `read-state`
  fails; nothing is applied. Redeploy with the operator's Google Cloud access
  from this repository and the retained `BROKER_CONFIG`. The state repository,
  its administrator access and its `config/` do not depend on the broker.
- **Read tenant data without the broker or KMS.** `recovery_recipient` in
  `config/settings.json` makes every state snapshot published from then on
  readable by that off-host identity, which neither the broker nor KMS ever
  holds. Config files are encrypted by the administrator, not the workflow, so
  what counts is the recipient list inside each file: list the recovery
  recipient in `.sops.yaml` so new files include it, and run
  `sops updatekeys` on each `config/*.sops.json` that existed before it was
  listed. With
  administrator access to the state repository and the recovery identity,
  `sops decrypt` reads a config file, and the state codec reads a snapshot:
  ```sh
  git -C STATE_REPOSITORY_CLONE show origin/state:state/SNAPSHOT.enc.tfstate > snapshot.enc.tfstate
  umask 077
  PYTHONPATH=INFRA_WORKFLOWS_CHECKOUT/components/workflow RECOVERY_IDENTITY_FILE=recovery.agekey \
    uv run --with PyYAML==6.0.3 --with simplejson==3.20.2 python -c '
  import os, pathlib, shutil, sys
  from infra_workflow import state_codec
  identity = pathlib.Path(os.environ["RECOVERY_IDENTITY_FILE"]).read_text()
  snapshot = pathlib.Path(sys.argv[1]).read_bytes()
  sys.stdout.buffer.write(state_codec.decrypt_state(shutil.which("sops"), snapshot, identity))
  ' snapshot.enc.tfstate > terraform.tfstate
  ```
  Set `recovery_recipient` before moving a tenant to the broker, and confirm
  it is listed among the recipients of each snapshot and config file before
  retiring any older key.
- **A KMS key is lost.** Cloud KMS destroys a key version only after its
  scheduled-destruction period, during which it can be restored. After a real
  loss: for an App, generate and import a new private key; for the config
  identity, follow [rotate keys](#rotate-keys) with the recovery identity; for a
  state identity, the snapshot must be decrypted with the recovery identity as
  above and encrypted again for a new identity. There is no command for that
  re-encryption yet, so it is an administrator procedure with
  [`state_codec.py`](../components/workflow/infra_workflow/state_codec.py).
