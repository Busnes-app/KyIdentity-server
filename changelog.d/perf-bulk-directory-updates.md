Changed

- **Changes that reach many people finish much faster (no schema change).** Changing a role, a group or an app for many people, suspending or deleting an organisation, "Resync Directory" and disconnecting a directory now write the updates and logouts of all people as lists. Before, they ran up to 58 statements for each person, and every other change waited meanwhile. What the apps receive is the same. If a group change affects several members, the revision of the app's roles now rises once instead of once per member.
