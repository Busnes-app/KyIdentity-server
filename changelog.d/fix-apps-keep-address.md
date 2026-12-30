Fixed

- **The mailbox address of somebody who uses Calendar or Vault stays (hosted, no schema change).** Calendar's encryption is tied to that address, and Vault keeps a person's first address for good. KyIdentity now refuses to change it once either app knows the person (`409 calendar_address_in_use`, `409 vault_address_in_use`), as it already does for Mail. Setting somebody's first address works as before. Stop older servers before the upgrade: one that still runs doesn't apply the rule. Self-hosted servers are not affected.
