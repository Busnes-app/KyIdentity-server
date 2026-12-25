Before you update

- **Stop every old KyIdentity server before the first new one starts (hosted).** Old and new servers tell the apps different usernames. Afterwards run "Resync Directory" once for each connector, so the apps also learn the new usernames of members they already have. Self-hosted servers need neither step for this change.
