// The reset ticket of this tab, so that a reload doesn't cost the link or code that bought it.
// It stays until it is used, refused or given up, and never longer than the server accepts it.
const KEY = 'kyidentity-recovery-ticket';
const LIFE = 10 * 60_000;

export type Ticket = { ticket: string; notice: string };

export function keepTicket(t: Ticket): Ticket {
  try {
    sessionStorage.setItem(KEY, JSON.stringify({ ...t, until: Date.now() + LIFE }));
    // Only /recover opens a kept ticket, whichever page bought it.
    window.history.replaceState(null, '', '/recover');
  } catch { /* a browser that keeps nothing: the ticket lives as long as the page */ }
  return t;
}

export function keptTicket(): Ticket | null {
  try {
    const t: unknown = JSON.parse(sessionStorage.getItem(KEY) ?? 'null');
    const v = t as { ticket?: unknown; notice?: unknown; until?: unknown } | null;
    if (v && typeof v.ticket === 'string' && typeof v.notice === 'string' && typeof v.until === 'number' && v.until > Date.now()) return { ticket: v.ticket, notice: v.notice };
  } catch { /* nothing usable */ }
  dropTicket();
  return null;
}

export function dropTicket() {
  try { sessionStorage.removeItem(KEY); } catch { /* nothing kept */ }
}
