// The password policy runs here, not on the server: the server never sees the password
// (spec §6). A modified client can skip it, which weakens only its own account.
export const MIN_PASSWORD = 12;
export const MAX_PASSWORD = 1024;

export function passwordProblem(password: string): string | null {
  if (password.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
  if (password.length > MAX_PASSWORD) return `Use at most ${MAX_PASSWORD} characters.`;
  return null;
}
