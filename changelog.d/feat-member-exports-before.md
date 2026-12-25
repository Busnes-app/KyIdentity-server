Before you update

- **Stop every old server before the first new one starts (hosted; schema version 68).** The upgrade gives organisations that are suspended or waiting for their deletion a new number, so that the apps read them again with the new `export` field. An old server that still runs would answer that number without the field, and the app wouldn't ask again. After a restore it also couldn't open an organisation again. Nothing changes for a self-hosted server.
