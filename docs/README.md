# Nebulavisory Documentation

This directory separates current project truth from vision, operator guidance,
qualification evidence, immutable history, and development records. Start with
the generated [project state](current/PROJECT_STATE.md), then use the sections
below according to the decision you need to make.

The golden qualification (alpha.17) is GitHub-only, and it stays the immutable
qualified baseline. Development main has moved on: accounts sign in to a
workspace of their own (ADR-107, ADR-108), and a native plane holds the authority
over what they connect: repositories, scans, findings, domains and sites (ADR-112
on). The earlier product was deleted in NX-9, and `7635a76f` is the last commit
that holds it. Older development records and history describe it, and may mention
retired providers; they are not active support contracts. The
[beta qualification plan](superpowers/plans/2026-10-06-beta-0-0-1-qualification.md)
keeps launch blocked until exact-candidate gates pass; the generated project
state names the next authorized action.

## Working on the repository

- [Where work begins](../CLAUDE.md) — who decides what, the rules that stay, and what waits for the owner
- [How to verify a change](../.claude/skills/verify/SKILL.md) — which checks, in which order, what each shows and what it does not
- [Security principles](current/SECURITY_PRINCIPLES.md) — what a change has to keep, with the decision behind each

## Current state

- [Six-system hardening review](current/SIX_SYSTEM_HARDENING.md) — reproduced defects, fixes, evidence and remaining qualification gaps

- [Project state](current/PROJECT_STATE.md) — generated release and gate status
- [Continuation prompt](current/CONTINUATION_PROMPT.md) — generated handoff for the next working session
- [Roadmap](current/ROADMAP.md) — approved delivery direction
- [Ownership map](current/OWNERSHIP_MAP.md) — who owns each area, module, table and database role

## Product intent

- [Founder vision](vision/FOUNDER_VISION.md) — complete intent with explicit maturity labels
- [Product vision](vision/PRODUCT_VISION.md)
- [UX vision](vision/UX_VISION.md) — how a page looks, and the five questions it keeps apart

Vision describes intent; it never proves delivery or qualification.

## Architecture and release

- [Architecture](architecture/ARCHITECTURE.md)
- [Architecture decisions](architecture/ARCHITECTURE_DECISIONS.md)
- [Public-alpha contract](release/PUBLIC_ALPHA.md)
- [Release security gates](release/RELEASE_SECURITY_GATES.md)
- [Recorded qualification baseline](release/QUALIFICATION_BASELINE.md)
- [Evidence index](release/EVIDENCE_INDEX.md)

## Operations and qualification

- [Product review remediation](qualification/PRODUCT_REVIEW_REMEDIATION.md) — PR #72 fixes, evidence and remaining release requirements
- [Render and Neon deployment](operations/DEPLOY_RENDER_NEON.md)
- [One Linux machine](operations/DEPLOY_VPS.md) — the image, its database and its backups on a server of one's own, and what an upgrade does in which order
- [Security deployment](operations/SECURITY_DEPLOYMENT.md)
- [Self-audit: what is publicly known of our own stack](operations/SELF_AUDIT.md)
- [Operator runbooks](operations/runbooks/OPERATOR_CHECKLIST.md)
- [What becomes of the earlier product's tables](../db/candidates/README.md) — a migration that nothing applies, and what its owner has to decide first
- [Public-alpha cohort checklist](qualification/PUBLIC_ALPHA_COHORT_CHECKLIST.md)
- [Known limitations](qualification/PUBLIC_ALPHA_KNOWN_LIMITATIONS.md)
- [Manual accessibility audit](qualification/accessibility/PUBLIC_ALPHA_MANUAL_AUDIT.md)

## Reference, history, and development records

- [Research registry](reference/RESEARCH_REGISTRY.md) — sources outside this repository, how far each was looked at, and what it touches
- [Metric contracts](reference/METRIC_CONTRACTS.md) — what each figure counts, out of what, and when it is not known
- [How a committed credential is told](reference/exposure-findings.md)
- [Names of the product and what still has an older one](reference/NAMING_INVENTORY.md)
- [Phase 1 historical roadmap](history/phase-1/ROADMAP.md)
- [Approved public-alpha plans](history/public-alpha/approved-plans/2026-07-29-public-alpha-master-sequence.md)
- [Development plans](superpowers/plans/2026-08-09-documentation-truth-architecture.md)
- [Approved documentation architecture](superpowers/specs/2026-08-09-documentation-truth-architecture-design.md)

Files under `docs/history/` preserve checkpoint evidence. They are not current
instructions and must not override `WORK_CONTINUITY.json` or generated current
state. Every Markdown file is classified exactly once in
`DOCUMENTATION_MANIFEST.json`. Its historical records are byte-bound by the
referenced `config/historical-document-integrity.json` SHA-256 baseline.
