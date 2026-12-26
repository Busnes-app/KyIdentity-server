Changed

- **Two facts no longer depend on the audit trail (schema version 75).** The notice "Your password was reset on ..." and the sign-outs an app was never told of are now stored on their own and shown for 180 days. The upgrade copies both from the audit trail, so nothing disappears. While servers of two versions run side by side, a reset or a given-up sign-out handled by the older one appears after the next start.
