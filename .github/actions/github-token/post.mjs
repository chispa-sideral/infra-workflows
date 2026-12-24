import { post } from './lib.mjs';

// Never fails the job: a token that could not be revoked expires by itself.
await post({
  env: process.env,
  fetch: globalThis.fetch,
  write: (line) => process.stdout.write(line + '\n'),
});
