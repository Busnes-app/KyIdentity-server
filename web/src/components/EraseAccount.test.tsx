import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ExportLinks, ExportOnly, KeepPlan, exportNotice, confirmsAddress, eraseSummary, erasedMessage, parseEraseScope } from './EraseAccount';
import { parseEnrollmentStatus, parseLauncher } from '../parsers';
import type { EnrollmentStatus } from '../types';

describe('Delete everything', () => {
  it('parses the options answer and refuses anything else', () => {
    const scope = { holder: true, otherMembers: 2, waits: true, address: 'alex@mail.example' };
    expect(parseEraseScope(scope)).toEqual(scope);
    for (const bad of [null, {}, { ...scope, holder: 'yes' }, { holder: true, otherMembers: 2, waits: true }, { ...scope, waits: undefined }, { ...scope, address: '' }]) {
      expect(() => parseEraseScope(bad)).toThrow();
    }
  });

  it('says what each click deletes', () => {
    expect(eraseSummary({ holder: false, otherMembers: 0, waits: false })).toMatch(/^Deletes your account .*organisation keeps their data/);
    expect(eraseSummary({ holder: true, otherMembers: 0, waits: false })).toBe('Deletes your account and everything in it, in every app.');
    const invited = eraseSummary({ holder: true, otherMembers: 0, waits: true });
    expect(invited).toMatch(/^Deletes your organisation\. .*deleted after 7 days/);
    expect(invited).not.toMatch(/export/);
    expect(eraseSummary({ holder: true, otherMembers: 1, waits: true })).toMatch(/The other member has up to 7 days to export/);
    expect(eraseSummary({ holder: true, otherMembers: 3, waits: true })).toMatch(/The other 3 members have up to 7 days/);
  });

  it('never says stored data is gone at the click', () => {
    for (const hosted of [false, true]) {
      expect(erasedMessage(false, hosted)).toMatch(/^Your account is deleted and you have been signed out\. /);
      expect(erasedMessage(false, hosted)).not.toMatch(/everything/i);
    }
    expect(erasedMessage(false, true)).toContain('removed from storage within about 32 days');
    expect(erasedMessage(false, false)).not.toContain('32 days');
    expect(erasedMessage(true, true)).toBe('You have been signed out. Everything is deleted after 7 days. Until then, other members who can still sign in can export their own data.');
  });

  it('reads exportOnly only when the server says true', () => {
    const base = { required: false, allowedMethods: ['totp'], deadline: 0, enrolled: false, restricted: false };
    expect(parseEnrollmentStatus(base)).toEqual(base);
    expect(parseEnrollmentStatus({ ...base, exportOnly: true })).toEqual({ ...base, exportOnly: true });
    expect(parseEnrollmentStatus({ ...base, exportOnly: 'yes' })).toEqual(base);
    expect(parseEnrollmentStatus({ ...base, exportOnly: true, paymentPaused: true })).toEqual({ ...base, exportOnly: true, paymentPaused: true });
    expect(parseEnrollmentStatus({ ...base, paymentPaused: 1, accountHolder: 1 })).toEqual(base);
    expect(parseEnrollmentStatus({ ...base, accountHolder: true, exportUntil: 4102444800 })).toEqual({ ...base, accountHolder: true, exportUntil: 4102444800 });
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
    for (const paused of [holder, member]) {
      expect(paused).not.toContain('being deleted');
      expect(paused).not.toContain('organisation export');
    }
    for (const text of [holder, member, deleted, page({})]) expect(text).toContain('This sign-in lasts one hour. After that, sign in again.');
  });

  it('says why the organisation is being deleted, and only what the server knows', () => {
    const until = `You can export your data until ${new Date(4102444800_000).toLocaleString()}.`;
    for (const [endReason, why] of [
      ['trial', 'Your free trial ended without a plan, so your organisation is being deleted.'],
      ['payment', 'Your plan ended because a payment stayed open, so your organisation is being deleted.'],
      ['plan', 'Your plan has ended, so your organisation is being deleted.'],
      ['holder', 'The account holder chose to delete everything, so your organisation is being deleted.'],
      [undefined, 'Your organisation is being deleted.'],
    ] as const) expect(exportNotice({ exportUntil: 4102444800, endReason })).toBe(`${why} ${until} This sign-in lasts one hour. After that, sign in again.`);
    const base = { required: false, allowedMethods: ['totp'], deadline: 0, enrolled: false, restricted: false };
    expect(parseEnrollmentStatus({ ...base, endReason: 'trial' })).toEqual({ ...base, endReason: 'trial' });
    expect(parseEnrollmentStatus({ ...base, endReason: 'new' })).toEqual(base);
  });

  it('offers billing to the account holder as a way to stay, never as an export', () => {
    const { applications: apps } = parseLauncher({ applications: [
      { id: 'kypost', key: 'client:kypost', name: 'Mail', url: 'https://mail.example.test/' },
      { id: 'pay', key: 'client:pay', name: 'Billing', url: 'https://pay.example.test/billing', portal: true },
    ] });
    const links = renderToStaticMarkup(createElement(ExportLinks, { apps, retry: () => {} }));
    expect(links).toContain('Export from Mail');
    expect(links).not.toContain('Billing');
    expect(renderToStaticMarkup(createElement(ExportLinks, { apps: apps.slice(1), retry: () => {} }))).toContain('no apps to export from');
    const keep = (more: Partial<EnrollmentStatus>) => renderToStaticMarkup(createElement(KeepPlan, { apps,
      enrollment: { required: false, allowedMethods: ['totp'], deadline: 0, enrolled: false, restricted: false, exportOnly: true, ...more } }));
    expect(keep({ accountHolder: true, endReason: 'trial' })).toContain('href="https://pay.example.test/billing"');
    expect(keep({ accountHolder: true, endReason: 'trial' })).toContain('Choose a plan to keep your organisation');
    expect(keep({ accountHolder: true, paymentPaused: true })).toContain('Settle the payment');
    expect(keep({ endReason: 'trial' })).toBe('');
    expect(keep({ accountHolder: true, endReason: 'holder' })).toBe('');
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
