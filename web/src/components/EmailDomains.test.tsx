import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it } from 'vitest';
import { parseOrgDomain, parseRecordChecks, StaffDomain } from '../customDomains';
import { StaffDomainsView } from './AdminDomains';
import { DomainView } from './EmailDomains';

const none = () => {};
const domain = (more = {}) => parseOrgDomain({ id: 'd1', domain: 'example.com', display: 'example.com', state: 'pending', record_name: '_kcdx.example.com', record_value: 'kcdx=token', created_at: 1_790_000_000, ...more });
const view = (d = domain(), more = {}) => renderToStaticMarkup(<DomainView domain={d} checks={null} busy={false} onCheck={none} onRotate={none} onRemove={none} {...more} />);

it('shows the exact name and value of a record, each with a copy button', () => {
  const html = view();
  expect(html).toContain('<code>_kcdx.example.com</code>');
  expect(html).toContain('<code>kcdx=token</code>');
  expect(html).toContain('aria-label="Copy the value of Ownership"');
  expect(html).not.toContain('Request a new signing key');
});

it('shows what it found and the merged value as text, never markup', () => {
  const checks = parseRecordChecks({ checks: [{ kind: 'spf', status: 'missing', found: ['<b>x</b>'], suggestion: 'v=spf1 include:a -all' }] });
  const html = view(domain({ state: 'verified', setup: [{ kind: 'spf', name: 'example.com', type: 'TXT', value: 'v=spf1 -all' }] }), { checks });
  expect(html).toContain('&lt;b&gt;x&lt;/b&gt;');
  expect(html).toContain('Use this instead');
});

it('offers no check while another account takes the domain over', () => {
  const html = view(domain({ state: 'releasing', release_at: 1_790_000_000 }));
  expect(html).not.toContain('Check now');
  expect(html).toContain('contact support now');
});

it('names the claimant and every holder in a review, with an action for each', () => {
  const row = (id: string, orgName: string, state: string): StaffDomain => ({ id, orgId: id, orgName, domain: 'example.com', display: 'example.com', state });
  const html = renderToStaticMarkup(<StaffDomainsView query="" onEnd={none} onRevoke={none} onSwitch={none}
    data={{ enabled: false, domains: [], overrides: [], reviews: [{ ...row('a', 'Asker', 'pending'), reason: 'both_proofs_present', holders: [row('b', 'Holder', 'verified')] }] }} />);
  expect(html).toContain('aria-label="End the claim of Asker on example.com"');
  expect(html).toContain('aria-label="Release example.com from Holder"');
  expect(html).toContain('>Switch on<');
});
