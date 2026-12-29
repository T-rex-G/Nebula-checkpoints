# Public Alpha Known Limitations

Status: **Release-blocking publication draft; qualification pending**

**Written for the earlier product**, whose workbench, invitations and testers'
data are deleted (ADR-130). It is no list of what the account workspace cannot
do: one has to be written before anybody is invited to that.

These limitations apply to the controlled `5.3.0-alpha.17.0` cohort. They must
be published without dilution if the exact candidate qualifies. A limitation
cannot conceal a failed gate, failed cleanup, or known critical/high defect.

## Service and cohort limits

- The cohort is invitation-only, lasts no more than two weeks, and is limited
  to 5–10 testers.
- Sandbox repositories are required. Production, irreplaceable, regulated, or
  materially sensitive repositories and data are prohibited.
- Live provider qualification requires a separately pre-created repository
  whose name begins `nvx-alpha17-`. The repository is retained; only the
  signed, per-run temporary branch and bounded proof files are removed.
- Render Free may stop after inactivity and can take time to wake. Availability,
  memory, CPU, and ephemeral filesystem behavior are Free-tier constraints.
- Neon Free may scale to zero, take time to wake, and is constrained by its Free
  storage, compute, and usage quotas.
- This is an evaluation service with no production availability, durability,
  performance, support-response, or recovery-time SLA.

## Provider and feature limits

- GitHub is the only supported repository provider and the only provider in
  golden qualification. Retired-provider connections and live jobs are removed.
- Existing retired-provider credentials must be revoked manually in the original
  provider settings; removing a local connection does not revoke a remote token.
- Verified live events are GitHub-only for this cohort.
- Optional YARA scanning is unavailable unless it is explicitly configured and
  qualifies against the exact candidate. Its absence is not represented as a
  completed scan.
- One short-lived signed activation authorizes one exact selected job set and
  the hashed identities of its GitHub or Render/Neon targets. It
  cannot be reused for a different target or a different job selection, and it
  cannot be presented twice: the approval identifier is spent on first use.
- The spend ledger is a CI cache rather than an external store. Deleting it, or
  a cache-service failure that drops the write after a run is authorized,
  restores the replay window for approvals still inside their 30-minute
  lifetime. Deleting it requires the same access that dispatching the workflow
  requires.

## Resource limits

- Git data and native push are limited to 16 MB.
- Direct uploads are limited to 25 MB.
- Only one upload may run at a time.
- At most 10 live clients and two clients per repository are allowed; hosted
  qualification may lower these limits.
- GitHub creation/deletion and notifications are experimental
  with deterministic coverage. Existing invitation repository scopes remain
  mandatory. Creation is personal-namespace only; deletion requires fresh
  authorization and provider administrator/deletion permissions. Notifications
  require a compatible personal connection and return up to 30 recent threads;
  code search returns up to 25 matches. Search is Supported in the registry;
  that label does not prove fresh live qualification for this candidate.

Any critical/high defect, capability-label mismatch, unsafe or unverified
mutation, credential/session exposure, cleanup failure, restore failure, or
failed go/no-go criterion closes the cohort. It is not an accepted limitation.
