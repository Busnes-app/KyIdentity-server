# KyIdentity documentation

## Purpose

Own the product's user manual and documentation workflow.

## Ownership

- `src/` owns manual chapters; existing reference documents and plans retain their own scope.
- `ACTIVE-DIRECTORY.md` owns AD connector setup, password-queue formats and the X25519-to-X-Wing/HybridSig agent re-key procedure.
- `RESTORE.md` owns whole-install restore and multi-tenant billing/erasure reconciliation before customer access resumes. `SUITE-DIRECTORY.md` owns the org-cache generation reset contract.
- `KEYRING.md` owns the encrypted keyring wire format, API, lifecycle and hosted Calendar administrator eligibility.
- `superpowers/specs/2026-12-13-org-admin-role-design.md` owns the customer Org Admin design, cross-service work items and council acceptance tests. Its normal-account exception is customer-scoped; D8 and instance administrator rules remain. Q7 recovery is approved but not implemented. `ORG-ADMIN.md` owns I1's dormant storage/admission/lifecycle contract, the `legacy_pending` grandfathering boundary, default-off hosted refusal, test coverage and I2/B1 integration seams. Claims, customer APIs and cross-service authority remain future work.
- [X4 writer lock spec](superpowers/specs/2026-11-30-kyidentity-per-org-locks.md) owns write scopes, ordering, and concurrency proofs. `RUNNING.md` owns the operator contract.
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
