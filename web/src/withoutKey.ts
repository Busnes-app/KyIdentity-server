import { names } from './brand';

/**
 * What is missing when somebody goes on to an app without its encryption key, or null where
 * the app opens nothing without it: then the page does not offer that way. Per app because
 * each decides for itself what a sign-in without a key may do (docs/KEYRING.md).
 */
export function withoutKey({ clientID, appName, role, hosted }: {
  clientID: string; appName: string; role: 'user' | 'admin'; hosted: boolean;
}): string | null {
  if (hosted) {
    switch (clientID) {
      case 'kypost':
      case 'kynotes':
      case 'kydrive':
      case 'kymessage': // registered under either name
      case 'kymessages':
        return null;
      case 'kycalendar':
        return role === 'admin'
          ? `Without it you can manage ${names.calendar}, but not make changes that need your signature.`
          : null;
      case 'kyvault':
        return `Without it ${names.vault} stays locked, unless your vault has its own master password.`;
    }
  }
  return `Without it ${appName} can't open or protect your encrypted data, and may stay locked.`;
}
