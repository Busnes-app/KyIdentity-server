import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { User } from '../types';
import { RecoveryNotice } from './RecoveryNotice';

const shown = (over: Partial<User>) =>
  renderToStaticMarkup(<RecoveryNotice user={{ id: 'u1', username: 'mia', mfaMethods: ['webauthn'], ...over } as User} onOpen={() => {}} />);

describe('the recovery notice', () => {
  it('says what is missing and where to add it', () => {
    expect(shown({ recoveryReadiness: 'codes' })).toContain('If you still have your codes, confirm them');
    expect(shown({ recoveryReadiness: 'passkeys' })).toContain('not on this phone');
    expect(shown({ recoveryReadiness: 'passkey_limit' })).toContain('Remove one');
    expect(shown({ recoveryReadiness: 'policy' })).toContain('Ask your administrator');
    expect(shown({ recoveryReadiness: 'codes' })).toContain('Open account settings');
  });

  it('is silent when nothing is missing, when the server says nothing, and before the first factor', () => {
    expect(shown({ recoveryReadiness: 'ready' })).toBe('');
    expect(shown({})).toBe('');
    expect(shown({ recoveryReadiness: 'codes', mfaMethods: [] })).toBe('');
  });
});
