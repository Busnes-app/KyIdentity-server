Fixed

- **The mailbox address of somebody who uses Calendar stays (hosted, no schema change).** Calendar's encryption is tied to that address, so KyIdentity now refuses to change it once Calendar knows the person (`409 calendar_address_in_use`), as it already does for Mail. Setting somebody's first address works as before. Self-hosted servers are not affected.
