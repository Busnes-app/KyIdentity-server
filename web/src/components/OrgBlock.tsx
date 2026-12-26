import { useState } from 'react';
import type { OrgLimitsData } from './OrgLimits';

const categories = { spam: 'Spam', fraud: 'Fraud', legal: 'Legal', other: 'Other' };
type Category = keyof typeof categories;
const isCategory = (v: string): v is Category => v in categories;

/** The last block staff set: for their page alone. */
export interface StaffBlock {
  category: string;
  note: string;
  /** Unix seconds. */
  at: number;
}

/** What staff ask for: a block, or what the organisation becomes without one. */
export type BlockRequest = { category: string; note: string } | { status: 'active' | 'suspended' | 'deletion_scheduled' };

const closes = 'Members can’t sign in. Nothing is deleted, and phones keep their data. Payments go on; stop them in Paddle if needed.';

export function blockPrompt(name: string, request: BlockRequest): string {
  if (!('status' in request)) return `Block ${name} for abuse? ${closes}`;
  switch (request.status) {
    case 'active': return `Open ${name}? Members can sign in again.`;
    case 'suspended': return `Lift the block on ${name} and keep it closed for an open payment? Members can sign in to export only.`;
    case 'deletion_scheduled': return `Lift the block on ${name}? Members can sign in to export until its deletion. A date less than 7 days ahead moves to 7 days ahead, unless the account holder asked for the deletion.`;
  }
}

/** Blocks an organisation for abuse, or lifts such a block or one of our own. Only staff can lift one. */
export function OrgBlockBox({ data, busy, onRequest }: {
  data: Pick<OrgLimitsData, 'name' | 'status' | 'status_reason' | 'delete_after' | 'restore_hold' | 'block'>;
  busy: boolean;
  onRequest: (request: BlockRequest) => void;
}) {
  const [category, setCategory] = useState<Category | ''>('');
  const [note, setNote] = useState('');
  const scheduled = data.status === 'deletion_scheduled';
  if (data.restore_hold || !scheduled && data.status !== 'active' && data.status !== 'suspended') return null;
  if (data.status_reason === 'abuse' || data.status_reason === 'operator') {
    const over = scheduled && data.delete_after * 1000 <= Date.now();
    return <section className="alert-box" aria-label="Block"><div>
      <p role="status"><strong>{data.status_reason === 'abuse' ? 'Blocked for abuse.' : 'Closed by our own decision.'}</strong> Members can’t sign in, also not to export.</p>
      {data.block && <p>Last block by staff on {new Date(data.block.at * 1000).toLocaleDateString()}: {isCategory(data.block.category) ? categories[data.block.category] : data.block.category}. {data.block.note}</p>}
      {over ? <p>The deletion date has passed, so there is nothing left to open.</p> : scheduled ? <>
        <p>It is deleted after {new Date(data.delete_after * 1000).toLocaleDateString()}. Without the block, members can export until then. A date less than 7 days ahead moves to 7 days ahead, unless the account holder asked for the deletion.</p>
        <button type="button" className="secondary-btn" disabled={busy} onClick={() => onRequest({ status: 'deletion_scheduled' })}>Lift the block</button>
      </> : <>
        <button type="button" className="secondary-btn" disabled={busy} onClick={() => onRequest({ status: 'active' })}>Open</button>{' '}
        <button type="button" className="secondary-btn" disabled={busy} onClick={() => onRequest({ status: 'suspended' })}>Keep closed, open payment</button>
      </>}
    </div></section>;
  }
  return <form aria-label="Block" onSubmit={e => { e.preventDefault(); onRequest({ category, note: note.trim() }); }}>
    <h3>Block for abuse</h3>
    <p>{closes} The apps close within about a minute.{scheduled && ' The deletion date stays, and members can no longer export.'}</p>
    <div className="form-group">
      <label className="form-label" htmlFor="block-category">Kind of abuse</label>
      <select className="form-input" id="block-category" required value={category} disabled={busy} onChange={e => setCategory(isCategory(e.target.value) ? e.target.value : '')}>
        <option value="">Choose one</option>
        {Object.entries(categories).map(([key, text]) => <option key={key} value={key}>{text}</option>)}
      </select>
    </div>
    <div className="form-group">
      <label className="form-label" htmlFor="block-note">Short reason for our own record</label>
      <input className="form-input" id="block-note" required maxLength={200} autoComplete="off" aria-describedby="block-note-hint" value={note} disabled={busy} onChange={e => setNote(e.target.value)} />
      <p id="block-note-hint">No names or addresses. Only staff can read it, and it goes with the organisation.</p>
    </div>
    <button className="secondary-btn" disabled={busy || !category || !note.trim()}>Block for abuse</button>
  </form>;
}
