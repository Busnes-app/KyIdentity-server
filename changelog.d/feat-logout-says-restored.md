Added

- **A logout says when a restore is the only cause (no schema change).** After `kyidentity restore` or `kyidentity fence-restored-database`, the back-channel logouts of the sign-ins it ended carry `ky_restored: true` beside `ky_reason: "sign_in_again"`. An app that knows it may let browsers keep their keys; the others end the session as before. The claim goes as soon as anything else ends that sign-in, such as a password change or the end of the person's access. [Contract](docs/INTEGRATIONS.md).
