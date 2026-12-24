// Client of the operator's token broker for one request: this job's GitHub OIDC identity for a
// short-lived token of another repository. No dependencies; `fetch`, the environment and the
// output writer are passed in.
import { createHash } from 'node:crypto';
import { appendFileSync } from 'node:fs';

// SHA-256 of each exact `INFRA_BROKER` value this release trusts. The action runs in a consumer's
// own job at any ref, so it accepts every broker `TRUSTED_BROKERS` lists in
// components/workflow/infra_workflow/broker_client.py. The contract suite fails unless the two
// sets are equal; see docs/broker.md#publish-the-broker-location.
export const TRUSTED_BROKERS = new Set([
  '57f28ee62d44067a152599121f01c0f98460eb4827f91781e75faaa12f679a89',
  'b02e053d5382e4756837dc97a676cf6704925d12fd30737545a5bd384b8cb55d',
]);

const FIELDS = ['audience', 'nonce', 'service_account', 'url', 'workload_identity_provider'];
const PROVIDER = /^projects\/[0-9]+\/locations\/global\/workloadIdentityPools\/[a-z0-9-]+\/providers\/[a-z0-9-]+$/;
const SERVICE_ACCOUNT = /^[a-z0-9-]+@[a-z0-9.-]+\.iam\.gserviceaccount\.com$/;
const REPOSITORY = /^[A-Za-z0-9-]+\/(?!\.{1,2}$)[A-Za-z0-9_.-]+$/;
const PERMISSION = /^([a-z_]{1,64}):[ \t]*(read|write)$/;
const JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const CATEGORY = /^[a-z_]{1,32}$/;
const STS = 'https://sts.googleapis.com/v1/token';
const IAM_CREDENTIALS = 'https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/';
const REVOCATION = 'https://api.github.com/installation/token';
const USER_AGENT = 'infra-workflows/2.0';
const UNAVAILABLE = 'GitHub token request failed';

// A refusal whose text is fixed here and safe to print; any other error is reported without its text.
export class Refused extends Error {}

function require(condition, message) {
  if (!condition) throw new Refused(message);
}

function validValue(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 4096 && value.trim() !== '' && !/[\r\n]/.test(value);
}

function command(name, value) {
  return `::${name}::` + value.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}

// The broker location from the caller-supplied `INFRA_BROKER` value, when `trusted` lists its digest.
export function configuration(raw, trusted = TRUSTED_BROKERS) {
  require(
    typeof raw === 'string' && raw.length > 0 && Buffer.byteLength(raw) <= 4096,
    'broker configuration missing; pass the broker input',
  );
  require(
    trusted.has(createHash('sha256').update(raw).digest('hex')),
    'broker configuration is not trusted by this workflow release',
  );
  let data = null;
  try {
    data = JSON.parse(raw);
  } catch {
    // Reported below with every other malformed value.
  }
  const fields = data !== null && typeof data === 'object' && !Array.isArray(data) ? Object.keys(data).sort() : [];
  require(
    fields.length === FIELDS.length && fields.every((name, index) => name === FIELDS[index] && validValue(data[name])),
    'invalid broker configuration',
  );
  const url = URL.canParse(data.url) ? new URL(data.url) : null;
  require(
    url !== null &&
      url.protocol === 'https:' &&
      url.hostname !== '' &&
      url.host === url.hostname &&
      url.username === '' &&
      url.password === '' &&
      url.pathname === '/' &&
      !/[?#]/.test(data.url) &&
      PROVIDER.test(data.workload_identity_provider) &&
      SERVICE_ACCOUNT.test(data.service_account) &&
      data.nonce.length >= 32,
    'invalid broker configuration',
  );
  return {
    url: 'https://' + url.hostname,
    audience: data.audience,
    workloadIdentityProvider: data.workload_identity_provider,
    serviceAccount: data.service_account,
  };
}

// The request the caller's inputs describe; the broker decides whether a grant covers it.
export function inputs(env) {
  const repository = env.INPUT_REPOSITORY ?? '';
  require(REPOSITORY.test(repository), 'invalid repository input; expected OWNER/NAME');
  const invalid = 'invalid permissions input; one `name: read|write` per line';
  const permissions = new Map();
  const lines = (env.INPUT_PERMISSIONS ?? '').split(/\r?\n/).map((line) => line.trim());
  for (const line of lines.filter((line) => line !== '')) {
    const match = PERMISSION.exec(line);
    require(match !== null && !permissions.has(match[1]), invalid);
    permissions.set(match[1], match[2]);
  }
  require(permissions.size > 0, invalid);
  return { repository, permissions: Object.fromEntries(permissions) };
}

async function body(response) {
  const text = await response.text();
  if (text.length > 65536) throw new Error('oversized answer');
  return text;
}

// This job's GitHub OIDC token for one audience, from the runner's token endpoint.
async function oidcToken(fetch, env, audience, mask) {
  const failure = 'GitHub OIDC token request failed';
  const [endpoint, bearer] = [env.ACTIONS_ID_TOKEN_REQUEST_URL, env.ACTIONS_ID_TOKEN_REQUEST_TOKEN];
  require(endpoint && bearer, 'GitHub OIDC capability required for the broker; grant id-token: write to the job');
  const url = URL.canParse(endpoint) ? new URL(endpoint) : null;
  require(
    url !== null && url.protocol === 'https:' && url.hostname !== '' && url.hash === '' && !endpoint.includes('#'),
    failure,
  );
  require(!url.searchParams.has('audience'), failure);
  url.searchParams.append('audience', audience);
  let token;
  try {
    const response = await fetch(url.href, {
      headers: { Authorization: 'Bearer ' + bearer },
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
    });
    require(response.ok, failure);
    token = JSON.parse(await body(response))?.value;
  } catch {
    throw new Refused(failure);
  }
  require(typeof token === 'string' && JWT.test(token), failure);
  mask(token);
  return token;
}

// POST JSON to a fixed HTTPS URL; returns the JSON object, or reports the broker's refusal category.
async function postJson(fetch, url, headers, value) {
  let response;
  let text;
  try {
    response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': USER_AGENT, ...headers },
      body: JSON.stringify(value),
      redirect: 'error',
      signal: AbortSignal.timeout(60000),
    });
    text = await body(response);
  } catch {
    throw new Refused(UNAVAILABLE);
  }
  let payload = null;
  try {
    payload = JSON.parse(text);
  } catch {
    // Not JSON: reported below without its text.
  }
  const object = payload !== null && typeof payload === 'object' && !Array.isArray(payload) ? payload : null;
  if (!response.ok) {
    const category = object?.error;
    const detail = typeof category === 'string' && CATEGORY.test(category) ? `: ${category}` : '';
    throw new Refused(`${UNAVAILABLE} (HTTP ${response.status}${detail})`);
  }
  require(object !== null, UNAVAILABLE);
  return object;
}

// One broker request: Google admits the caller at the edge, the broker verifies the raw job token.
export async function request({ env, fetch, mask, trusted = TRUSTED_BROKERS }) {
  const broker = configuration(env.INPUT_BROKER, trusted);
  const wanted = inputs(env);
  const exchange = {
    grantType: 'urn:ietf:params:oauth:grant-type:token-exchange',
    audience: '//iam.googleapis.com/' + broker.workloadIdentityProvider,
    scope: 'https://www.googleapis.com/auth/cloud-platform',
    requestedTokenType: 'urn:ietf:params:oauth:token-type:access_token',
    subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt',
    subjectToken: await oidcToken(fetch, env, 'https://iam.googleapis.com/' + broker.workloadIdentityProvider, mask),
  };
  const federated = (await postJson(fetch, STS, {}, exchange)).access_token;
  require(validValue(federated), UNAVAILABLE);
  mask(federated);
  const identity = (
    await postJson(
      fetch,
      IAM_CREDENTIALS + broker.serviceAccount + ':generateIdToken',
      { Authorization: 'Bearer ' + federated },
      { audience: broker.url, includeEmail: true },
    )
  ).token;
  require(validValue(identity), UNAVAILABLE);
  mask(identity);
  const headers = {
    Authorization: 'Bearer ' + identity,
    'X-GitHub-OIDC-Token': await oidcToken(fetch, env, broker.audience, mask),
  };
  const token = (await postJson(fetch, broker.url + '/v1/github-token', headers, wanted)).token;
  require(validValue(token), UNAVAILABLE);
  // Registered before anything else sees the token, so no later failure can print it.
  mask(token);
  return token;
}

// Best effort: end an installation token's life now instead of at its one-hour expiry.
export async function revoke(fetch, token) {
  try {
    const response = await fetch(REVOCATION, {
      method: 'DELETE',
      headers: { Authorization: 'Bearer ' + token, 'User-Agent': USER_AGENT },
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
    });
    return response.status === 204;
  } catch {
    return false;
  }
}

// The action's main step. Returns whether the token was issued; prints only fixed text.
export async function main({ env, fetch, write, trusted = TRUSTED_BROKERS, append = appendFileSync }) {
  try {
    const token = await request({ env, fetch, trusted, mask: (value) => write(command('add-mask', value)) });
    try {
      // Saved first: from here the post step revokes the token however the job ends.
      append(env.GITHUB_STATE, `token=${token}\n`);
    } catch {
      // Without saved state there is no post step for this token, so it is not handed out.
      const revoked = await revoke(fetch, token);
      throw new Refused(
        'could not save the token for the post step; it is not returned and ' +
          (revoked ? 'was revoked' : 'could not be revoked, so it expires within an hour of its issue'),
      );
    }
    append(env.GITHUB_OUTPUT, `token=${token}\n`);
    return true;
  } catch (error) {
    write(command('error', error instanceof Refused ? error.message : UNAVAILABLE));
    return false;
  }
}

// The action's post step: revoke the token the main step saved, if it saved one.
export async function post({ env, fetch, write }) {
  const token = env.STATE_token;
  if (!token) return;
  if (!(await revoke(fetch, token))) {
    write(command('warning', 'the token could not be revoked now; it expires within an hour of its issue'));
  }
}
