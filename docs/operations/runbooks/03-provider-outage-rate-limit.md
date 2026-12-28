# Provider outage or rate limit

## Trigger

Use this runbook when GitHub or the identity provider answers 429 or 5xx, when scans wait or fail for that reason, or when nobody can sign in.

## Containment

Nothing has to be stopped at GitHub: the product writes nothing there. Ask for no further scans, and leave those that wait. Do not end anybody's session: a session that is open works until it has to be confirmed at the identity provider again, and ending it would only make that sooner.

```bash
set -euo pipefail
curl --proto '=https' --fail --silent --show-error --max-time 10 --write-out '%{http_code}\n' --output /dev/null "$NV_ALPHA_BASE_URL/healthz" | grep -qx '200'
curl --proto '=https' --fail --silent --show-error --max-time 10 --write-out '%{http_code}\n' --output /dev/null "$NV_ALPHA_BASE_URL/readyz" | grep -qx '200'
curl --proto '=https' --fail --silent --show-error --max-time 10 "$NV_ALPHA_BASE_URL/api/version"
```

These answer whether or not a provider does: none of them asks one.

## Verification

Read the provider's own status page. Find in the logs what it answered, by the correlation id that a page or a scan names. Do not copy a header that carries a credential.

## Recovery

When the provider answers again, look at the scans that failed meanwhile and ask for them again. GitHub keeps a delivery that failed: send it again from the GitHub App's own delivery log. A removal or a suspension that was missed is the one that matters: compare the App's installations at GitHub with the connections shown here.

## Evidence

Record the provider, safe status code counts, correlation identifiers, the scans asked for again, the deliveries sent again, and UTC recovery time. Exclude repository names and credentials.

```bash
set -euo pipefail
date -u +%Y-%m-%dT%H:%M:%SZ
git rev-parse HEAD
```
