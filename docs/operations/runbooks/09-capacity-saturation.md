# Capacity saturation

## Trigger

Use this runbook for repeated 429/503 responses, memory pressure, a Neon quota warning, or answers that stay slower than what was measured before.

## Containment

Lower, and do not raise, `NV_LIVE_CLIENTS_TOTAL` and `NV_LIVE_CLIENTS_PER_REPO`. A scan takes most of the memory: cancel the one that runs on its repository's page, and turn automatic scans off for the repositories that ask for most of them. If that is not enough, `NV_NATIVE_ASSETS_SERVES=sites` runs no scan worker, and the repositories' pages then say that they are not available. Accounts keep working.

## Verification

Compare the status counts, restarts and memory that the host shows with what they were before.

```bash
set -euo pipefail
NV_READY_RESPONSE="$(mktemp)"
trap 'rm -f -- "$NV_READY_RESPONSE"' EXIT
NV_READY_TRANSPORT_EXIT=0
NV_READY_STATUS="$(curl --proto '=https' --silent --show-error --max-time 10 --write-out '%{http_code}' --output "$NV_READY_RESPONSE" "$NV_ALPHA_BASE_URL/readyz")" || NV_READY_TRANSPORT_EXIT=$?
printf 'ready_status=%s ready_transport_exit=%s\n' "$NV_READY_STATUS" "$NV_READY_TRANSPORT_EXIT"
cat "$NV_READY_RESPONSE"
test "$NV_READY_TRANSPORT_EXIT" -eq 0
test "$NV_READY_STATUS" = 200
```

The probe records status and body without `--fail` so a degraded response is
captured as evidence, and the assertions run afterwards. Verification therefore
prints what it saw and then fails, rather than passing silently because `curl`
does not treat an HTTP 503 as an error.

## Recovery

Raise nothing until the cause is known. Turn the automatic scans on again one by one.

## Evidence

Record the limits, status counts, restart count, memory, what was turned off, and UTC recovery time. Never record cookies or repository names.

```bash
set -euo pipefail
date -u +%Y-%m-%dT%H:%M:%SZ
git rev-parse HEAD
```
