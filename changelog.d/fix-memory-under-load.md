Changed

- **Memory use under load stays within the container's limit (no schema change).** With a memory limit, the server now leaves more room beside password hashing: it hashes five passwords at once at 768 MiB (before: eight) and eight at 1 GiB, and one at 512 MiB (before: five). It also bounds its open connections; idle ones make way for new ones, and the health checks are answered even when all are in use. Give KyIdentity 1 GiB in production if many people sign in at the same time. Without a memory limit nothing changes, and `GOMEMLIMIT` still wins when it is set.
