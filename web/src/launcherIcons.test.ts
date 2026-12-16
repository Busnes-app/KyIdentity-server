import { readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { LAUNCHER_ICONS, SUITE_ICONS, launcherIcon, suiteIconUrl } from './launcherIcons';

// The server rejects any icon name outside its allowlist, so the picker and the allowlist
// must be the same set. Read the Go source rather than trusting either side's memory.
function serverAllowlist(): string[] {
  const go = readFileSync(new URL('../../internal/api/admin_handlers.go', import.meta.url), 'utf8');
  const block = go.match(/var launcherIcons = map\[string\]bool\{([\s\S]*?)\n\}/);
  if (!block) throw new Error('launcherIcons map not found in admin_handlers.go');
  return [...block[1].matchAll(/"([a-z0-9-]+)":\s*true/g)].map((m) => m[1]).sort();
}

describe('launcher icons', () => {
  it('matches the server allowlist exactly, plus favicon', () => {
    const web = ['favicon', ...LAUNCHER_ICONS.map(([name]) => name)].sort();
    expect(web).toEqual(serverAllowlist());
  });

  it('has no duplicate names and resolves each to a component', () => {
    const names = LAUNCHER_ICONS.map(([name]) => name);
    expect(new Set(names).size).toBe(names.length);
    for (const name of names) expect(launcherIcon(name)).toBeDefined();
    expect(launcherIcon('javascript')).toBeUndefined();
  });
});

describe('suite icons', () => {
  it('matches the server suiteIcons list exactly', () => {
    const go = readFileSync(new URL('../../internal/api/icon_handlers.go', import.meta.url), 'utf8');
    const block = go.match(/var suiteIcons = map\[string\]bool\{([\s\S]*?)\n\}/);
    if (!block) throw new Error('suiteIcons map not found in icon_handlers.go');
    const server = [...block[1].matchAll(/"([a-z0-9-]+)":\s*true/g)].map((m) => m[1]).sort();
    expect(SUITE_ICONS.map(([app]) => app).sort()).toEqual(server);
  });

  it('lists Contacts and Tasks', () => {
    expect(suiteIconUrl('suite:kycontacts')).toBe('/suite-icons/kycontacts.png');
    expect(suiteIconUrl('suite:kytasks')).toBe('/suite-icons/kytasks.png');
  });

  it('lists Vault and Billing', () => {
    expect(suiteIconUrl('suite:kyvault')).toBe('/suite-icons/kyvault.png');
    expect(suiteIconUrl('suite:kybilling')).toBe('/suite-icons/kybilling.png');
    expect(suiteIconUrl('suite:vaultwarden')).toBeUndefined();
  });

  // Ky ships web/public/suite-icons; the Krotri build overlays hosted/public/suite-icons, so
  // both sets hold exactly the listed apps, each a 64x64 PNG.
  it('bundles a 64px icon per listed app in both flavours', () => {
    const apps = SUITE_ICONS.map(([app]) => `${app}.png`).sort();
    for (const dir of ['../public/suite-icons/', '../hosted/public/suite-icons/']) {
      const url = new URL(dir, import.meta.url);
      expect(readdirSync(url).sort()).toEqual(apps);
      for (const file of apps) {
        const png = readFileSync(new URL(file, url));
        expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([64, 64]);
      }
    }
  });

  it('resolves only listed names to a bundled file', () => {
    for (const [app] of SUITE_ICONS) {
      expect(suiteIconUrl(`suite:${app}`)).toBe(`/suite-icons/${app}.png`);
    }
    for (const name of ['suite:', 'suite:../x', 'suite:kydrive/../../api', 'suite:KyDrive', 'suite:KyDash', 'suite:kydash/../../api', 'suite:ky-dashboard', 'kydrive', 'favicon', 'globe', 'icon:kydrive', 'suite:contacts', 'suite:KyTasks', 'suite:kytasks.png']) {
      expect(suiteIconUrl(name)).toBeUndefined();
    }
  });
});
