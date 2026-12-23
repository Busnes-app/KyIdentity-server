import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it } from 'vitest';
import { LauncherLoadError } from './UserDashboard';

it('shows a launcher that could not be read as an error with a retry, never as no applications', () => {
  const html = renderToStaticMarkup(<LauncherLoadError retry={() => {}} />);
  expect(html).toContain('role="alert"');
  expect(html).toContain('Your applications could not be loaded.');
  expect(html).toContain('>Try again</button>');
  expect(html).not.toContain('No applications');
});
