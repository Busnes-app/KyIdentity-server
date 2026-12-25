import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it } from 'vitest';
import { parseMe } from '../parsers';
import { AlertsUnmailed, LauncherLoadError } from './UserDashboard';

it('shows a launcher that could not be read as an error with a retry, never as no applications', () => {
  const html = renderToStaticMarkup(<LauncherLoadError retry={() => {}} />);
  expect(html).toContain('role="alert"');
  expect(html).toContain('Your applications could not be loaded.');
  expect(html).toContain('>Try again</button>');
  expect(html).not.toContain('No applications');
});

it('warns while the server says that nobody is mailed about alerts', () => {
  const me = { id: 'u', username: 'staff', role: 'admin', status: 'active' };
  const html = (value: unknown) => renderToStaticMarkup(<AlertsUnmailed user={parseMe({ ...me, alertsUnmailed: value })} />);
  expect(html(true)).toContain('Nobody is mailed when an alert opens');
  expect(html(undefined)).toBe('');
  expect(html(false)).toBe('');
});
