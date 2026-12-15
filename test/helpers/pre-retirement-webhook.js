'use strict';

/*
 * A webhook live events registered before NX-2 retired the route that
 * connected them. The intake still takes its deliveries and every disconnect
 * still removes it: that is the read-only compatibility the retirement delta
 * keeps (docs/architecture/mission/NX2_RETIREMENT_DELTA.json). A test seeds
 * the state the route left, as it left it: the server's record with the
 * delivery secret sealed, GitHub's hook id, and for an alpha tester the hook's
 * resource key and the tester's claim on it.
 */
const crypto = require('node:crypto');
const { providerResourceKeyHash } = require('../../apps/api/src/modules/identity-access/domain/provider-disconnect.ts');

async function webhookConnectedBeforeRetirement(application, client, { owner, repo, identityKey, providerHookId = null, testerId = null }) {
  const hookId = crypto.randomBytes(24).toString('hex');
  const secret = crypto.randomBytes(32).toString('base64url');
  const resourceKeyHash = testerId
    ? providerResourceKeyHash({ provider: 'github', authority: 'github.com', resourceType: 'provider-webhook', resourceReference: providerHookId })
    : null;
  await client.query(
    `INSERT INTO nv_webhooks(hook_id,provider,owner,repo,identity_key,secret_enc,active,provider_hook_id,alpha_resource_key_hash)
     VALUES($1,'github',$2,$3,$4,$5,true,$6,$7)`,
    [hookId, owner.toLowerCase(), repo.toLowerCase(), identityKey, application.core.seal({ secret }), providerHookId, resourceKeyHash]
  );
  if (testerId) {
    await application.core.alphaPrivacyStore.claimProviderWebhookOwnership({ testerId, identityKey, provider: 'github', resourceKeyHash });
  }
  return { hookId, secret, url: `${application.url}/hooks/github/${hookId}` };
}

module.exports = { webhookConnectedBeforeRetirement };
