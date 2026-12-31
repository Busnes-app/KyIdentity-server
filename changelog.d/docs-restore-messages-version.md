Changed

- **Before a restore, every KyMessages server must run a release with KyMessages #249 (docs only).** All older ones have to be stopped; there is no waiting time. With an older one, browsers delete their keys when a restore signs people out. `docs/INTEGRATIONS.md` says when an app of your own may keep a browser's keys although an older logout arrives late.
