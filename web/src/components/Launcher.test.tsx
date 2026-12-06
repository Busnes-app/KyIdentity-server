import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AppIcon, LauncherView } from './Launcher';

const icon = (iconName: string) =>
  renderToStaticMarkup(<AppIcon app={{ id: 'kydrive', key: 'client:kydrive', name: 'KyDrive', url: 'https://drive.example.com/', iconName, enabled: true }} />);

describe('AppIcon', () => {
  it('draws a bundled suite icon from this origin', () => {
    expect(icon('suite:kydrive')).toContain('src="/suite-icons/kydrive.png"');
  });

  it('keeps an explicit lucide icon or the favicon', () => {
    expect(icon('globe')).not.toContain('<img');
    expect(icon('favicon')).toContain('src="https://drive.example.com/favicon.ico"');
  });

  it('never turns an unlisted suite name into a URL', () => {
    expect(icon('suite:../x')).not.toContain('<img');
  });
});

describe('LauncherView dock', () => {
  it('sets balanced column counts for its apps and keeps their order', () => {
    const names = ['Calendar', 'Drive', 'Chat', 'Notes', 'Mail', 'Contacts', 'Tasks'];
    const apps = names.map(name => ({ id: name, key: `client:${name}`, name, url: `https://${name}.example.com/`, iconName: 'globe', enabled: true }));
    const html = renderToStaticMarkup(<LauncherView arranged={{ layout: 'dock', groups: [{ name: 'Apps', apps }], hidden: [] }} onUnhide={() => {}} />);
    expect(html).toContain('style="--dock-cols:4;--dock-cols-narrow:4"');
    expect([...html.matchAll(/href="https:\/\/(\w+)\./g)].map(m => m[1])).toEqual(names);
  });
});
