import { apiJson } from './api';
import { parseAuthStep, parseBeginLogin } from './parsers';
import { getPasskeyAssertion } from './webauthn';

export async function hostedPasskeyLogin({ address, interaction = '' }: { address: string; interaction?: string }) {
  const options = await apiJson('/api/auth/hosted-passkey/login/begin', parseBeginLogin, {
    method: 'POST', body: JSON.stringify({ address }),
  });
  const assertion = await getPasskeyAssertion(options, undefined, 'required');
  return apiJson('/api/auth/hosted-passkey/login/finish', parseAuthStep, {
    method: 'POST', body: JSON.stringify({ address, interaction, ...assertion }),
  });
}
