# KyIdentity documentation

## Purpose

Own the product's user manual and documentation workflow.

## Ownership

- `src/` owns manual chapters; existing reference documents and plans retain their own scope.
- `ACTIVE-DIRECTORY.md` owns AD connector setup, password-queue formats and the X25519-to-X-Wing/HybridSig agent re-key procedure.
- `RESTORE.md` owns whole-install restore and multi-tenant billing/erasure reconciliation before customer access resumes. `SUITE-DIRECTORY.md` owns the org-cache generation reset contract.
- `KEYRING.md` owns the encrypted keyring wire format, API, lifecycle and hosted Calendar administrator eligibility.
- `OFFICE-NETWORKS.md` owns the implemented customer office-network contract: the switch, deny-list refresh and freshness rules, the interim staff routes, holder confirmation, evidence, verification and lifecycle.
- `SEEN-HEADS.md` owns the KyDrive seen-heads record routes, device proof, limits and compaction rule.
- `superpowers/specs/2026-12-13-org-admin-role-design.md` owns the proposed customer Org Admin contract, cross-service work items and council acceptance tests: accepted grants, plan/permanent-admin invariants, Calendar authority/receipts and independent manifest checkpoints, offline-root custody, customer-controlled signing recovery/bounded reconciliation, browser auth/metadata limits, serialized shared-plan admission/billing compensation, and immutable mail bindings with bounded inbound leases. Its normal-account exception is customer-scoped; D8 and instance administrator rules remain. Implementation, recovery approval and trust-boundary review are pending.
- `superpowers/specs/2026-12-19-org-office-networks-design.md` owns the proposed hosted per-org office networks contract: verification (attestation, admin confirmation, member evidence), C-silent pre-auth matching, per-org and install-wide budgets, the per-source guard, the deny list and its tests. Accepted (owner decisions Q1–Q11, 19 Dec 2026). Part 1 (data, deny list, interim path) is implemented ([OFFICE-NETWORKS.md](OFFICE-NETWORKS.md)); matching, budgets and Tier 1 are pending, and Tier 1 must ship before launch.
- [X4 writer lock spec](superpowers/specs/2026-11-30-kyidentity-per-org-locks.md) owns write scopes, ordering, and concurrency proofs. `RUNNING.md` owns the operator contract.
- [Fast mobile sign-in spec](superpowers/specs/2026-12-11-fast-mobile-signin-design.md) owns the proposed hosted Android re-sign-in contract, atomic exact-factor issuance, immutable generation provenance, current renewal/attestation authority, expiry-safe acknowledgment recovery, client retirement and required regression proofs; implementation and device qualification remain pending.
- `PROOF-OF-WORK.md` owns the proof-of-work client protocol, settings and metrics.
- `VERIFY-RECOVERY.md` owns Verify configuration, attempt fencing, country policy, notices and provider qualification limits.
- Root README owns the product entry point; CONTRIBUTING.md and SECURITY.md own their policies.

## Local Contracts

- `book.toml` and `src/` own the user manual; `src/SUMMARY.md` lists every chapter.
- Describe implemented behavior and preserve release/readiness limits. Root README and referenced runbooks remain authoritative for exact commands and policy.
- Keep setup, user tasks, troubleshooting, security references and contribution guidance current when product behavior changes.
- `book/` is generated and ignored. `.github/workflows/docs.yml` builds/checks the book and uploads an artifact; public-site publication is separate.
- Verify with `mdbook build docs` and `python3 docs/check-links.py` from the repository root. The checker validates generated local links/anchors, not external URLs.

## Work Guidance

- Use task-based language for users. Link detailed configuration and contributor material from their own chapters.

## Verification

- `mdbook build docs`
- `python3 docs/check-links.py`

## Child DOX Index

None.
