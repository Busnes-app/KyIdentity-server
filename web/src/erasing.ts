import { names } from './brand';

/** What a dialog says before every action whose logout reaches all of a person's devices
 * (ky_reason access_revoked, docs/INTEGRATIONS.md). */
export const DEVICES_ERASE = 'Phone apps delete the data they keep, and linked computers the files they synced from ' +
  `${names.drive}. That includes devices not signed in again since a password change. What was never uploaded stays on the computer.`;

/** The question before ending one other session. */
export const ENDING_ONE = 'Sign out that session? A phone app that signed in through it deletes the data it keeps.';
