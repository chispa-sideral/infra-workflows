// Runs the `github-token` action's own code for the contract suite. Every request the action
// makes is handed, unchanged, to the suite's loopback relay, which plays the network.
import { main, post } from '../../.github/actions/github-token/lib.mjs';

const relay = (url, options = {}) =>
  globalThis.fetch(process.env.CONTRACT_RELAY, {
    method: options.method ?? 'GET',
    headers: { ...options.headers, 'X-Contract-Url': url },
    body: options.body,
  });
const write = (line) => process.stdout.write(line + '\n');

if (process.argv[2] === 'post') {
  await post({ env: process.env, fetch: relay, write });
} else {
  const trusted = new Set([process.env.CONTRACT_TRUSTED]);
  process.exitCode = (await main({ env: process.env, fetch: relay, write, trusted })) ? 0 : 1;
}
