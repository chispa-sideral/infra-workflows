// The action against a fake network: what it sends, in which order, and what it never prints.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { TRUSTED_BROKERS, configuration, inputs, main, post } from '../lib.mjs';

const PROVIDER = 'projects/1/locations/global/workloadIdentityPools/pool/providers/github';
const LOCATION = {
  url: 'https://broker.example.invalid',
  audience: 'broker-audience',
  workload_identity_provider: PROVIDER,
  service_account: 'invoker@example-project.iam.gserviceaccount.com',
  nonce: 'n'.repeat(32),
};
const JOB_TOKEN = { [`https://iam.googleapis.com/${PROVIDER}`]: 'federation.job.jwt', 'broker-audience': 'broker.job.jwt' };
const SECRETS = ['request-bearer', 'federation.job.jwt', 'broker.job.jwt', 'federated-access', 'google-identity', 'ghs_installation'];

const digest = (raw) => createHash('sha256').update(raw).digest('hex');
const answer = (status, value) => new Response(value === null ? null : JSON.stringify(value), { status });

// One run of the action: the network it sees, and everything it wrote anywhere.
function world(overrides = {}) {
  const raw = overrides.broker ?? JSON.stringify(LOCATION);
  const run = {
    requests: [],
    lines: [],
    files: [],
    // Every line written and every file append, in the order they happened.
    sequence: [],
    answers: {
      sts: () => answer(200, { access_token: 'federated-access' }),
      identity: () => answer(200, { token: 'google-identity' }),
      broker: () => answer(200, { token: 'ghs_installation' }),
      revoke: () => answer(204, null),
      ...overrides.answers,
    },
    env: {
      INPUT_BROKER: raw,
      INPUT_REPOSITORY: 'other/shared',
      INPUT_PERMISSIONS: 'contents: read',
      ACTIONS_ID_TOKEN_REQUEST_URL: 'https://actions.example.invalid/token?api-version=2',
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-bearer',
      GITHUB_STATE: 'state-file',
      GITHUB_OUTPUT: 'output-file',
      ...overrides.env,
    },
    trusted: overrides.trusted ?? new Set([digest(raw)]),
  };
  run.fetch = async (url, options = {}) => {
    const target = new URL(url);
    run.requests.push({ url, method: options.method ?? 'GET', headers: options.headers ?? {}, body: options.body, redirect: options.redirect });
    if (target.hostname === 'actions.example.invalid') {
      return (run.answers.oidc ?? (() => answer(200, { value: JOB_TOKEN[target.searchParams.get('audience')] })))(target);
    }
    if (target.hostname === 'sts.googleapis.com') return run.answers.sts();
    if (target.hostname === 'iamcredentials.googleapis.com') return run.answers.identity();
    if (target.hostname === 'api.github.com') return run.answers.revoke();
    return run.answers.broker();
  };
  run.write = (line) => {
    run.lines.push(line);
    run.sequence.push(line);
  };
  run.append = (file, text) => {
    if (overrides.failing === file) throw new Error('disk full: ' + text);
    run.files.push([file, text]);
    run.sequence.push(`${file} << ${text.trim()}`);
  };
  run.main = () => main({ env: run.env, fetch: run.fetch, write: run.write, trusted: run.trusted, append: run.append });
  return run;
}

function printedOutsideMasks(run) {
  const visible = run.lines.filter((line) => !line.startsWith('::add-mask::')).join('\n');
  return SECRETS.filter((secret) => visible.includes(secret));
}

test('a granted request sends the job identity through Google to the broker and returns its token', async () => {
  const run = world({ env: { INPUT_PERMISSIONS: 'contents: read\n\n  packages:write\r\n' } });
  assert.equal(await run.main(), true);
  const [federation, sts, identity, brokerToken, broker] = run.requests;
  assert.equal(run.requests.length, 5);
  assert.equal(federation.url, `https://actions.example.invalid/token?api-version=2&audience=${encodeURIComponent(`https://iam.googleapis.com/${PROVIDER}`)}`);
  assert.equal(federation.headers.Authorization, 'Bearer request-bearer');
  assert.equal(sts.url, 'https://sts.googleapis.com/v1/token');
  assert.deepEqual(JSON.parse(sts.body), {
    grantType: 'urn:ietf:params:oauth:grant-type:token-exchange',
    audience: `//iam.googleapis.com/${PROVIDER}`,
    scope: 'https://www.googleapis.com/auth/cloud-platform',
    requestedTokenType: 'urn:ietf:params:oauth:token-type:access_token',
    subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt',
    subjectToken: 'federation.job.jwt',
  });
  assert.equal(
    identity.url,
    'https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/invoker@example-project.iam.gserviceaccount.com:generateIdToken',
  );
  assert.equal(identity.headers.Authorization, 'Bearer federated-access');
  assert.deepEqual(JSON.parse(identity.body), { audience: 'https://broker.example.invalid', includeEmail: true });
  assert.equal(new URL(brokerToken.url).searchParams.get('audience'), 'broker-audience');
  assert.equal(broker.url, 'https://broker.example.invalid/v1/github-token');
  assert.equal(broker.method, 'POST');
  assert.equal(broker.headers.Authorization, 'Bearer google-identity');
  assert.equal(broker.headers['X-GitHub-OIDC-Token'], 'broker.job.jwt');
  assert.deepEqual(JSON.parse(broker.body), { repository: 'other/shared', permissions: { contents: 'read', packages: 'write' } });
  assert.ok(run.requests.every((request) => request.redirect === 'error'));
  // Masked, then saved for the post step, then handed out; every credential is masked on arrival.
  assert.deepEqual(run.sequence.slice(-3), [
    '::add-mask::ghs_installation',
    'state-file << token=ghs_installation',
    'output-file << token=ghs_installation',
  ]);
  assert.deepEqual(run.files, [['state-file', 'token=ghs_installation\n'], ['output-file', 'token=ghs_installation\n']]);
  assert.deepEqual(
    run.lines,
    ['federation.job.jwt', 'federated-access', 'google-identity', 'broker.job.jwt', 'ghs_installation'].map((value) => `::add-mask::${value}`),
  );
});

test('a broker location the release does not list is refused before any request', async () => {
  const raw = JSON.stringify(LOCATION);
  for (const [name, broker, trusted] of [
    ['unlisted', raw, new Set()],
    ['listed with other whitespace', raw + '\n', new Set([digest(raw)])],
    ['missing', '', new Set([digest('')])],
    ['the release list by default', raw, undefined],
  ]) {
    const run = world({ broker, trusted: trusted ?? TRUSTED_BROKERS });
    assert.equal(await run.main(), false, name);
    assert.deepEqual([run.requests, run.files], [[], []], name);
    assert.match(run.lines[0], /^::error::broker configuration (is not trusted by this workflow release|missing)/, name);
  }
  assert.ok([...TRUSTED_BROKERS].every((value) => /^[a-f0-9]{64}$/.test(value)));
});

test('a trusted value must still be a well-formed location', () => {
  const accepted = configuration(JSON.stringify(LOCATION), new Set([digest(JSON.stringify(LOCATION))]));
  assert.deepEqual(accepted, {
    url: 'https://broker.example.invalid',
    audience: 'broker-audience',
    workloadIdentityProvider: PROVIDER,
    serviceAccount: LOCATION.service_account,
  });
  for (const changed of [
    { url: 'http://broker.example.invalid' },
    { url: 'https://broker.example.invalid:8443' },
    { url: 'https://user@broker.example.invalid' },
    { url: 'https://broker.example.invalid/v1' },
    { url: 'https://broker.example.invalid/?x=1' },
    { url: 'https://broker.example.invalid/#x' },
    { workload_identity_provider: 'projects/example/locations/global/workloadIdentityPools/pool/providers/github' },
    { service_account: 'invoker@example.com' },
    { nonce: 'short' },
    { audience: '' },
    { audience: 7 },
    { extra: 'field' },
    { nonce: undefined },
  ]) {
    const raw = JSON.stringify({ ...LOCATION, ...changed });
    assert.throws(() => configuration(raw, new Set([digest(raw)])), /invalid broker configuration/, raw);
  }
  for (const raw of ['[]', 'null', '{']) {
    assert.throws(() => configuration(raw, new Set([digest(raw)])), /invalid broker configuration/, raw);
  }
});

test('inputs name one repository and one level per permission', () => {
  assert.deepEqual(inputs({ INPUT_REPOSITORY: 'other/shared', INPUT_PERMISSIONS: 'contents: read' }), {
    repository: 'other/shared',
    permissions: { contents: 'read' },
  });
  for (const env of [
    { INPUT_REPOSITORY: 'shared', INPUT_PERMISSIONS: 'contents: read' },
    { INPUT_REPOSITORY: 'other/shared/infra', INPUT_PERMISSIONS: 'contents: read' },
    { INPUT_REPOSITORY: 'other/..', INPUT_PERMISSIONS: 'contents: read' },
    { INPUT_REPOSITORY: 'other/shared', INPUT_PERMISSIONS: '' },
    { INPUT_REPOSITORY: 'other/shared', INPUT_PERMISSIONS: 'contents' },
    { INPUT_REPOSITORY: 'other/shared', INPUT_PERMISSIONS: 'contents: admin' },
    { INPUT_REPOSITORY: 'other/shared', INPUT_PERMISSIONS: 'contents: read\ncontents: write' },
    { INPUT_REPOSITORY: 'other/shared', INPUT_PERMISSIONS: '__proto__: read\n__proto__: write' },
    { INPUT_REPOSITORY: 'other/shared', INPUT_PERMISSIONS: '{"contents": "read"}' },
  ]) {
    assert.throws(() => inputs(env), /invalid (repository|permissions) input/, JSON.stringify(env));
  }
});

test('the runner token endpoint is used as given, over https, for exactly one audience', async () => {
  for (const [name, env] of [
    ['no capability', { ACTIONS_ID_TOKEN_REQUEST_URL: '' }],
    ['no bearer', { ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' }],
    ['plain http', { ACTIONS_ID_TOKEN_REQUEST_URL: 'http://actions.example.invalid/token' }],
    ['a fragment', { ACTIONS_ID_TOKEN_REQUEST_URL: 'https://actions.example.invalid/token#x' }],
    ['an audience already chosen', { ACTIONS_ID_TOKEN_REQUEST_URL: 'https://actions.example.invalid/token?audience=other' }],
  ]) {
    const run = world({ env });
    assert.equal(await run.main(), false, name);
    assert.deepEqual([run.requests, run.files], [[], []], name);
    assert.match(run.lines[0], /^::error::GitHub OIDC (capability required|token request failed)/, name);
  }
  for (const [name, oidc] of [
    ['an error', () => answer(500, { value: 'a.b.c' })],
    ['not a token', () => answer(200, { value: 'request-bearer leaked\n::set-output' })],
    ['no value', () => answer(200, {})],
    ['not JSON', () => new Response('<html>')],
  ]) {
    const run = world({ answers: { oidc } });
    assert.equal(await run.main(), false, name);
    assert.deepEqual(run.lines, ['::error::GitHub OIDC token request failed'], name);
  }
});

test('a refusal reports the status and the broker category, and nothing it was sent', async () => {
  for (const [name, answers, message] of [
    ['refused', { broker: () => answer(403, { error: 'not_granted' }) }, 'GitHub token request failed (HTTP 403: not_granted)'],
    ['odd category', { broker: () => answer(403, { error: 'ghs_installation\n::add' }) }, 'GitHub token request failed (HTTP 403)'],
    ['no body', { broker: () => answer(502, null) }, 'GitHub token request failed (HTTP 502)'],
    ['edge refusal', { broker: () => new Response('<html>google-identity</html>', { status: 401 }) }, 'GitHub token request failed (HTTP 401)'],
    ['sts refusal', { sts: () => answer(400, { error: 'invalid_grant', error_description: 'federation.job.jwt' }) }, 'GitHub token request failed (HTTP 400: invalid_grant)'],
    ['no token', { broker: () => answer(200, {}) }, 'GitHub token request failed'],
    ['multi-line token', { broker: () => answer(200, { token: 'ghs_installation\nsecond' }) }, 'GitHub token request failed'],
    ['a list', { broker: () => answer(200, ['ghs_installation']) }, 'GitHub token request failed'],
    ['unreachable', { broker: () => Promise.reject(new Error('connect to google-identity failed')) }, 'GitHub token request failed'],
    ['oversized', { identity: () => new Response('x'.repeat(65537)) }, 'GitHub token request failed'],
  ]) {
    const run = world({ answers });
    assert.equal(await run.main(), false, name);
    assert.equal(run.lines.at(-1), `::error::${message}`, name);
    assert.deepEqual(run.files, [], name);
    assert.deepEqual(printedOutsideMasks(run), [], name);
  }
});

test('a token that cannot be saved for the post step is revoked at once and not returned', async () => {
  const run = world({ failing: 'state-file' });
  assert.equal(await run.main(), false);
  const revocation = run.requests.at(-1);
  assert.deepEqual([revocation.url, revocation.method], ['https://api.github.com/installation/token', 'DELETE']);
  assert.equal(revocation.headers.Authorization, 'Bearer ghs_installation');
  assert.deepEqual(run.files, []);
  assert.equal(run.lines.at(-1), '::error::could not save the token for the post step; it is not returned and was revoked');
  assert.deepEqual(printedOutsideMasks(run), []);
  // The report says what happened to the token, not what was attempted.
  const stranded = world({ failing: 'state-file', answers: { revoke: () => answer(503, null) } });
  assert.equal(await stranded.main(), false);
  assert.equal(
    stranded.lines.at(-1),
    '::error::could not save the token for the post step; it is not returned and could not be revoked, so it expires within an hour of its issue',
  );
  assert.deepEqual([stranded.files, printedOutsideMasks(stranded)], [[], []]);
  // A token already saved is the post step's to revoke, whatever happens to the output.
  const saved = world({ failing: 'output-file' });
  assert.equal(await saved.main(), false);
  assert.deepEqual(saved.files, [['state-file', 'token=ghs_installation\n']]);
  assert.equal(saved.requests.length, 5);
  assert.deepEqual(printedOutsideMasks(saved), []);
});

test('the post step revokes the saved token and never fails the job', async () => {
  const run = world();
  await post({ env: { STATE_token: 'ghs_installation' }, fetch: run.fetch, write: run.write });
  assert.equal(run.requests.length, 1);
  assert.deepEqual([run.requests[0].url, run.requests[0].method], ['https://api.github.com/installation/token', 'DELETE']);
  assert.equal(run.requests[0].headers.Authorization, 'Bearer ghs_installation');
  assert.deepEqual(run.lines, []);
  for (const revoke of [() => answer(401, { message: 'Bad credentials' }), () => Promise.reject(new Error('ghs_installation'))]) {
    const failed = world({ answers: { revoke } });
    await post({ env: { STATE_token: 'ghs_installation' }, fetch: failed.fetch, write: failed.write });
    assert.deepEqual(failed.lines, ['::warning::the token could not be revoked now; it expires within an hour of its issue']);
  }
  // The main step never obtained a token: nothing to revoke, nothing sent.
  const nothing = world();
  await post({ env: {}, fetch: nothing.fetch, write: nothing.write });
  assert.deepEqual([nothing.requests, nothing.lines], [[], []]);
});

test('the entry points run the two steps and set the exit status', () => {
  const entry = (name, env) =>
    spawnSync(process.execPath, [fileURLToPath(new URL(`../${name}`, import.meta.url))], { env, encoding: 'utf8' });
  const refused = entry('main.mjs', { INPUT_BROKER: '' });
  assert.deepEqual(
    [refused.status, refused.stdout, refused.stderr],
    [1, '::error::broker configuration missing; pass the broker input\n', ''],
  );
  const idle = entry('post.mjs', {});
  assert.deepEqual([idle.status, idle.stdout, idle.stderr], [0, '', '']);
});
