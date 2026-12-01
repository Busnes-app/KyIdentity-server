import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const source = readFileSync(new URL('./components/GuidedOnboarding.tsx', import.meta.url), 'utf8')
  .replace(/^\s*\/\/.*$/gm, '');

// OPAQUE: no server ever receives a password. Until the OPAQUE client lands, the guided
// page must not collect or send one.
describe('GuidedOnboarding', () => {
  it('has no password input and sends nothing', () => {
    expect(source).not.toMatch(/type=["']password["']/);
    expect(source).not.toMatch(/method:|body:|fetch\(/);
    expect(source).not.toMatch(/\bpassword\s*[:,}]/i);
  });

  it('shows the password step as a placeholder', () => {
    expect(source).toContain('Set your password');
  });
});
