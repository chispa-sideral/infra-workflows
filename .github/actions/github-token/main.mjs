import { main } from './lib.mjs';

const granted = await main({
  env: process.env,
  fetch: globalThis.fetch,
  write: (line) => process.stdout.write(line + '\n'),
});
process.exitCode = granted ? 0 : 1;
