import { describe, expect, it } from 'vitest';
import { ApiError } from '../api';
import { pushFinishProblem, unsentPushNotice } from './LoginView';

describe('a sign-in that sent no push', () => {
  // A phone-only user retrying while a push waits must learn why no request arrived.
  it('explains a push method with no challenge, and nothing else', () => {
    expect(unsentPushNotice({ mfaMethods: ['push'] })).toContain('Wait a few minutes');
    expect(unsentPushNotice({ mfaMethods: ['push'], challengeId: 'c1' })).toBeNull();
    expect(unsentPushNotice({ mfaMethods: ['totp'] })).toBeNull();
  });
});

describe('a phone approval that could not finish the sign-in', () => {
  it('starts the sign-in again only when the approval no longer counts', () => {
    const refused = pushFinishProblem(new ApiError(401, { error: 'mfa_not_approved', error_description: 'Push challenge is not approved' }));
    expect(refused).toEqual({ again: true, message: expect.stringContaining('Sign in again') });
    expect(pushFinishProblem(new ApiError(500, { error: 'internal_error' })).again).toBe(false);
    expect(pushFinishProblem(new TypeError('Failed to fetch'))).toEqual({ again: false, message: 'Failed to fetch' });
  });
});
