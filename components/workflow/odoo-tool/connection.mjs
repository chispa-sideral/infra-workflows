// The connection of every `odoo` stack: the login the broker issued for it, and nothing a stack can choose.
// The client is the one stateman itself depends on. Pinning it here too could install a second copy of it.
import { OdooClient, configFromEnv, inspectModulePrerequisites } from '@godoo-dev/client';
import { createConnection } from '@godoo-dev/stateman';

const READS = new Set(['fields_get', 'search_read']);
const writes = process.env.INFRA_ODOO_WRITES === 'true';

/** Sends no call that could change a record unless this is an apply, and no key to where a redirect points. */
async function send(url, init) {
  const { service, args } = JSON.parse(init.body).params;
  if (!writes && service !== 'common' && !(service === 'object' && READS.has(args[4]))) {
    throw new Error(`a preview only reads: ${args[3]}.${args[4]} was not sent`);
  }
  return fetch(url, { ...init, redirect: 'error' });
}

const config = configFromEnv();
const client = new OdooClient({ ...config, fetch: send });
await client.authenticate();

export default createConnection(client, {
  url: config.url,
  inspectAddons: (names, options) => inspectModulePrerequisites(client, names, options),
});
