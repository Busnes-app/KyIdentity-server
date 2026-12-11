import { isValidElement } from 'react';
import { describe, expect, it } from 'vitest';
import { exportOnlyPage } from './App';
import { KeyringHandoff } from './components/KeyringHandoff';

// Vault keyring design test 16(e): an export-only session reaches the keyring handoff on
// /keyring-handoff and its export screen everywhere else.
describe('export-only routing', () => {
  const user = { id: 'u', username: 'u', displayName: 'U', email: 'u@x.test', role: 'user' as const,
    enrollment: { required: false, allowedMethods: [], deadline: 0, enrolled: false, restricted: false, exportOnly: true } };
  const exportScreen = <main className="ky-content">export</main>;

  it('renders the handoff page on /keyring-handoff only', () => {
    const page = exportOnlyPage(user, '/keyring-handoff', exportScreen);
    expect(isValidElement(page) && page.type).toBe(KeyringHandoff);
    for (const path of ['/', '/keyring-handoff/', '/device', '/settings', '/keyring-handoffx']) {
      expect(exportOnlyPage(user, path, exportScreen)).toBe(exportScreen);
    }
  });
});
