import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ExportLinks, ExportOnly, confirmsAddress, eraseSummary, erasedMessage, parseEraseScope } from './EraseAccount';
import { parseEnrollmentStatus } from '../parsers';
import type { EnrollmentStatus } from '../types';

describe('Delete everything', () => {
  it('parses the options answer and refuses anything else', () => {
    const scope = { holder: true, otherMembers: 2, address: 'alex@mail.example' };
    expect(parseEraseScope(scope)).toEqual(scope);
    for (const bad of [null, {}, { ...scope, holder: 'yes' }, { holder: true, otherMembers: 2 }, { ...scope, address: '' }]) {
      expect(() => parseEraseScope(bad)).toThrow();
    }
  });

  it('says what each click deletes', () => {
    expect(eraseSummary({ holder: false, otherMembers: 0 })).toMatch(/^Deletes your account .*organisation keeps their data/);
    expect(eraseSummary({ holder: true, otherMembers: 0 })).toBe('Deletes your account and everything in it, in every app.');
    expect(eraseSummary({ holder: true, otherMembers: 1 })).toMatch(/The other member has 7 days to export/);
    expect(eraseSummary({ holder: true, otherMembers: 3 })).toMatch(/The other 3 members have 7 days/);
  });

  it('never says stored data is gone at the click', () => {
    for (const hosted of [false, true]) {
      expect(erasedMessage(false, hosted)).toMatch(/^Your account is deleted and you have been signed out\. /);
      expect(erasedMessage(false, hosted)).not.toMatch(/everything/i);
    }
    expect(erasedMessage(false, true)).toContain('removed from storage within about 32 days');
    expect(erasedMessage(false, false)).not.toContain('32 days');
    expect(erasedMessage(true, true)).toBe('You have been signed out. The other members have 7 days to export their own data.');
  });

  it('reads exportOnly only when the server says true', () => {
    const base = { required: false, allowedMethods: ['totp'], deadline: 0, enrolled: false, restricted: false };
    expect(parseEnrollmentStatus(base)).toEqual(base);
    expect(parseEnrollmentStatus({ ...base, exportOnly: true })).toEqual({ ...base, exportOnly: true });
    expect(parseEnrollmentStatus({ ...base, exportOnly: 'yes' })).toEqual(base);
    expect(parseEnrollmentStatus({ ...base, exportOnly: true, paymentPaused: true })).toEqual({ ...base, exportOnly: true, paymentPaused: true });
    expect(parseEnrollmentStatus({ ...base, paymentPaused: 1, accountHolder: 1, planEnded: 'yes' })).toEqual(base);
    expect(parseEnrollmentStatus({ ...base, accountHolder: true, exportUntil: 4102444800, planEnded: true })).toEqual({ ...base, accountHolder: true, exportUntil: 4102444800, planEnded: true });
  });

  it('says on the export page whether a payment is open or the organisation goes', () => {
    const page = (more: Partial<EnrollmentStatus>) => renderToStaticMarkup(createElement(ExportOnly, { onLogout: () => {},
      enrollment: { required: false, allowedMethods: ['totp'], deadline: 0, enrolled: false, restricted: false, exportOnly: true, ...more } }));
    // Only the account holder can settle a payment.
    const holder = page({ paymentPaused: true, accountHolder: true });
    expect(holder).toContain('Your plan is paused because of an open payment. You can export your data or settle the payment.');
    const member = page({ paymentPaused: true });
    expect(member).toContain('Ask the person who manages your plan');
    expect(member).not.toContain('settle');
    const deleted = page({ exportUntil: 4102444800 });
    expect(deleted).toContain(`You can export your data until ${new Date(4102444800_000).toLocaleString()}.`);
    expect(deleted).toContain('Checking organisation export');
    expect(deleted).not.toContain('payment');
    const ended = page({ exportUntil: 4102444800, planEnded: true });
    expect(ended).toContain('Your plan has ended. You can export your data until');
    expect(ended).not.toContain('being deleted');
    for (const paused of [holder, member]) {
      expect(paused).not.toContain('being deleted');
      expect(paused).not.toContain('organisation export');
    }
    for (const text of [holder, member, deleted, ended, page({})]) expect(text).toContain('This sign-in lasts one hour. After that, sign in again.');
  });

  it('never shows a failed or loading app list as nothing to export', () => {
    const render = (apps: Parameters<typeof ExportLinks>[0]['apps']) => renderToStaticMarkup(createElement(ExportLinks, { apps, retry: () => {} }));
    expect(render('loading')).toContain('Loading your apps');
    expect(render('failed')).toContain('could not be loaded');
    expect(render('failed')).toContain('Try again');
    for (const state of ['loading', 'failed'] as const) expect(render(state)).not.toContain('no apps');
    expect(render([])).toContain('You have no apps to export from.');
    expect(render([{ id: 'kypost', key: 'client:kypost', name: 'KyPost', url: 'https://mail.example.test/', iconName: '', enabled: true }]))
      .toContain('<a href="https://mail.example.test/" target="_blank" rel="noopener noreferrer">Export from KyPost</a>');
  });

  it('confirms only the exact address, and never an empty one', () => {
    expect(confirmsAddress('  Alex@Example.test ', 'alex@example.test')).toBe(true);
    expect(confirmsAddress('alex@example.tes', 'alex@example.test')).toBe(false);
    expect(confirmsAddress('', '')).toBe(false);
    expect(confirmsAddress('   ', '')).toBe(false);
  });
});
