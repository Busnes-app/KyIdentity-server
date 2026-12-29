Changed

- **A hosted server's staff pages show what staff work with (multi-tenant only).** The organisation
  finder is now the first page, with an organisation's status, seats and limits and the way to its
  users, groups and activity. Suite sync is a read-only status for each app; its repair actions
  are on a new Operations page. Pages for what the deployment sets are gone there: app
  connections, OAuth clients, inbound SCIM, access requests, disaster recovery, mail delivery,
  branding and suite settings. The server refuses those changes too, except revoking an
  inbound SCIM token, deleting its connector and rotating a proxy app's edge secret, and its
  answers no longer carry the addresses it delivers to. A page your account has no rights to now
  says so.
  Self-hosted servers keep every page.
- **`POST /api/admin/systems/{id}/address-match` (multi-tenant only)** tells a deployment script
  whether a connector has the address it expects.
