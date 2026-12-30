Added

- **KyNotes learns that an organisation has paid (hosted).** Its entries in `GET /api/suite/orgs` now carry `external_send` and `external_send_since`, as KyDrive's do, so that KyNotes can offer public links only some time after the first payment. The mail limits stay with KyPost, and no other app gets the fields. No migration: KyNotes reads the whole list once by itself. See [the contract](docs/SUITE-DIRECTORY.md#external-mail-after-first-payment-hosted-only).
