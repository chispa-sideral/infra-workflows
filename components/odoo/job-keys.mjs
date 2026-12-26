// The one server action and one cron the infra-workflows broker needs in a tenant's Odoo 18, as
// `@godoo-dev/stateman` resources. Copy this file beside the resource file that calls `jobKeys`;
// docs/bootstrap.md#odoo-job-keys describes the setup.
import { lookup, resource } from '@godoo-dev/stateman';

export const ACTION = 'infra_workflows.job_key_action';
export const CRON = 'infra_workflows.job_key_cron';

// Only keys with this prefix are ever deleted.
const PREFIX = 'infra-workflows job ';
// Keys of consumers' applications. They stay until someone deletes them in Odoo.
const RUNTIME_PREFIX = 'infra-workflows runtime ';
// A managed job runs for at most 45 minutes. Odoo keeps accepting an expired key it has cached until
// the next cron run, and its scheduler can start that a minute or more late: together within an hour.
const LIFETIME_MINUTES = 50;
const CRON_MINUTES = 5;

const actionCode = (brokerUserId) => `
# Mints and revokes the Odoo keys of one infra-workflows job, and mints the keys it delivers to applications.
# Managed by infra-workflows; do not edit.
# Internal users may start this action, so the caller is checked before anything else.
if env.uid != ${brokerUserId}:
    raise UserError('Only the infra-workflows broker may run this action.')
request = env.context.get('infra_workflows') or {}
check_run_id = request.get('check_run_id')
if not (isinstance(check_run_id, str) and check_run_id.isascii() and check_run_id.isdigit()):
    raise UserError('A job execution ID is required.')
name = '${PREFIX}' + check_run_id
if request.get('operation') in ('mint', 'mint_runtime'):
    expires = datetime.datetime.utcnow() + datetime.timedelta(minutes=${LIFETIME_MINUTES})
    if request.get('operation') == 'mint_runtime':
        # For an application: no expiry date, and a name that neither the revoke below nor the cron matches.
        name, expires = '${RUNTIME_PREFIX}' + check_run_id, None
    minted = []
    # One key per requested user, in order. An error undoes them all.
    for user_id in request.get('user_ids'):
        if not isinstance(user_id, int) or isinstance(user_id, bool):
            raise UserError('No key can be minted for this user.')
        # Active users only, said here because the caller's context could switch Odoo's own filter off.
        user = env['res.users'].sudo().search([('id', '=', user_id), ('active', '=', True)])
        # With a key of the broker's own user, a job could run this action itself.
        if len(user) != 1 or user.id == env.uid:
            raise UserError('No key can be minted for this user.')
        # Odoo creates the key for the user of the environment.
        key = env['res.users.apikeys'].with_user(user).sudo()._generate(None, name, expires)
        minted.append({'login': user.login, 'api_key': key})
    action = {'keys': minted}
elif request.get('operation') == 'revoke':
    keys = env['res.users.apikeys'].sudo().search([('name', '=', name)])
    action = {'revoked': len(keys)}
    keys.unlink()
    # Odoo caches accepted credentials; without this a deleted key keeps working.
    env.registry.clear_cache()
else:
    raise UserError('Unknown operation.')
`;

const cronCode = `
# Removes expired infra-workflows job keys that a lost job left behind. Managed by infra-workflows; do not edit.
env['res.users.apikeys'].sudo().search([
    ('name', '=like', '${PREFIX}%'),
    ('expiration_date', '<', datetime.datetime.utcnow()),
]).unlink()
# Always: Odoo's own daily cleanup may have deleted such a key already, and it leaves the credential cache as it is.
env.registry.clear_cache()
`;

/** The resources for a broker that logs in as the Odoo user with ID `brokerUserId`. */
export function jobKeys({ brokerUserId }) {
  if (!Number.isSafeInteger(brokerUserId) || brokerUserId <= 0) {
    throw new Error("brokerUserId must be the numeric ID of the broker's Odoo user");
  }
  return [
    resource('ir.actions.server', ACTION, {
      name: 'infra-workflows: job keys',
      model_id: lookup('ir.model', { model: 'res.users.apikeys' }),
      state: 'code',
      code: actionCode(brokerUserId),
      // base.group_user, whose ID Odoo fixes. Without a group, Odoo asks for write access to the model.
      groups_id: [lookup('res.groups', { id: 1 })],
    }),
    resource('ir.cron', CRON, {
      name: 'infra-workflows: remove expired job keys',
      // Odoo runs a cron only when its user may write this model. Administrators may; no one may write API keys.
      model_id: lookup('ir.model', { model: 'ir.cron' }),
      state: 'code',
      code: cronCode,
      interval_number: CRON_MINUTES,
      interval_type: 'minutes',
      active: true,
    }),
  ];
}
