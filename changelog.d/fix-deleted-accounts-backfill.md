Fixed

- **Erasure orders cover people deleted before the upgrade to schema version 69 (hosted; schema version 80).** The upgrade fills in the record of deleted accounts once, from the removals KyIdentity itself decided and recorded. A person it has no such record of, or whose organisation is not certain, is still refused. The migration only adds rows, needs no downtime and is forward only.
