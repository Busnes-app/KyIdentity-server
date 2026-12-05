# KyIdentity documentation

## Purpose

Own the product's user manual and documentation workflow.

## Ownership

- `src/` owns manual chapters; existing reference documents and plans retain their own scope.
- `ACTIVE-DIRECTORY.md` owns AD connector setup, password-queue formats and the X25519-to-X-Wing/HybridSig agent re-key procedure.
- `RESTORE.md` owns whole-install restore and multi-tenant billing/erasure reconciliation before customer access resumes. `SUITE-DIRECTORY.md` owns the org-cache generation reset contract.
- `KEYRING.md` owns the encrypted keyring wire format, API and lifecycle contract.
- [X4 writer lock spec](superpowers/specs/2026-11-30-kyidentity-per-org-locks.md) owns write scopes, ordering, and concurrency proofs. `RUNNING.md` owns the operator contract.
- `PROOF-OF-WORK.md` owns the proof-of-work client protocol, settings and metrics.
- [Hosted recovery design](superpowers/specs/2026-11-30-hosted-onboarding-recovery-design.md) owns the proposed Twilio Verify `customCode` lifecycle, configured US/EU destination policy, US1 privacy disclosure and SendGrid SMTP/signed-event boundary and deployment intent example. It does not enable providers; mandatory SMS notice delivery remains a separate approval and qualification gate.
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
