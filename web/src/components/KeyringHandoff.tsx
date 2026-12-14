import { LoginLoader } from '../LoginLoader';
import { wipeTransfer } from '../keyringCrypto';
import { useEffect, useRef, useState } from 'react';
import { ApiError, errorMessage } from '../api';
import {
  buildHandoffErrorURL, buildHandoffRedirectURL, formatRecoveryKey, importKeyringSecret,
  newKeyringSecret, newTransfer, newWrappedAppKey, openTransfer, parseRecoveryKey,
  sealHandoffKey, transferCode, unwrapAppKey, unwrapRoot, wrapRoot,
} from '../keyringCrypto';
import type { PendingTransfer, RingContext } from '../keyringCrypto';
import { createKeyringDevice, findKeyringDevice, forgetKeyringDevice } from '../keyringDevice';
import { getKeyringPasskey, keyringPRFAvailable } from '../keyringPRF';
import {
  cancelHandoff, claimTransfer, completeHandoff, credentialBytes, fetchWrapper,
  finishHandoff, loadHandoff, provisionApp, restartURL, ringPaths, saveAppKey, writeRing,
} from '../keyringAPI';
import type { KeyringHandoffCompletion, KeyringHandoffDetails, WrapperInfo } from '../keyringAPI';
import type { User } from '../types';
import { AuthFrame } from './AuthFrame';
import { isCancelled, useStepUp } from './StepUpPrompt';
import { names, profile } from '../brand';
import { CodeNotVerified } from './CodeNotVerified';

export const NOT_APPROVED = 'This code has not been approved yet. Approve it on your trusted browser, then choose Finish unlocking. If more than 5 minutes have passed, cancel and start again.';

/** Claims an approved transfer. The server answers 404 until the other browser approves, and after the request expires. */
export async function claimApproved<T>(claim: () => Promise<T>): Promise<T> {
  try {
    return await claim();
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) throw new Error(NOT_APPROVED);
    throw err;
  }
}

/** The pending new-browser request: instructions, the code on its own full-width line, then the actions. */
export function TransferRequest({ code, busy, onFinish, onCancel }: { code: string; busy: boolean; onFinish: () => void; onCancel: () => void }) {
  return (
    <div className="alert-box" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
      <p style={{ margin: 0 }}>On a trusted browser, open <strong>Settings → Keyring</strong> and approve this code within 5 minutes:</p>
      <code className="font-mono" style={{ display: 'block', wordBreak: 'break-all', lineHeight: 1.5 }}>{code}</code>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
        <button type="button" className="primary-btn" disabled={busy} onClick={onFinish}>Finish unlocking</button>
        <button type="button" className="secondary-btn" disabled={busy} onClick={onCancel}>Cancel request</button>
      </div>
    </div>
  );
}

type Stage = 'loading' | 'setup_keyring' | 'unlock' | 'provision_app' | 'locked' | 'ready_native' | 'native_fallback' | 'redirecting' | 'retry' | 'restart' | 'fatal';

type NativePending = {
  kind: 'subkey';
  details: KeyringHandoffDetails;
  context: RingContext;
  keyVersion: number;
};

type NativeFallbackState =
  | { kind: 'timed'; target: string; appName: string; actionLabel: string; remainingSec: number }
  | { kind: 'expired'; appName: string }
  | { kind: 'untimed'; target: string; appName: string; actionLabel: string };

const NATIVE_FALLBACK_TTL_SEC = 55;

// Hosted builds create each app's first key silently and never rotate it (see docs/KEYRING.md).
const hosted = profile !== 'ky';

function ringContextFrom(details: KeyringHandoffDetails, versionOverride?: string): RingContext {
  return {
    issuer: details.issuer,
    org_id: details.org_id,
    user_id: details.user_id,
    keyring_version: versionOverride ?? details.keyring_version,
  };
}

function downloadKit(text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'suite-emergency-kit.txt';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Controls after a failed completion: retry or cancel before it was consumed, restart after. */
export function HandoffRecovery({ stage, busy, restart, nativeCallback = false, appName, onRetry, onCancel }: {
  stage: 'retry' | 'restart';
  busy: boolean;
  restart: string | null;
  nativeCallback?: boolean;
  appName?: string;
  onRetry: () => void;
  onCancel: () => void;
}) {
  return <div className="action-row" style={{ marginTop: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
    {stage === 'retry' ? <>
      <button type="button" className="primary-btn" disabled={busy} onClick={onRetry}>Try again</button>
      <button type="button" className="secondary-btn" disabled={busy} onClick={onCancel}>Cancel sign-in</button>
    </> : <>
      {restart && (nativeCallback
        ? <a className="primary-btn" href={restart}>Return to {appName ?? 'the app'}</a>
        : <button type="button" className="primary-btn" onClick={() => window.location.replace(restart)}>Restart sign-in</button>)}
      <a className="secondary-btn" href="/">Back to {names.account}</a>
    </>}
  </div>;
}

/** Tap-to-continue gate for native Android callbacks (mints the 60 s code on tap). */
export function NativeReady({ appName, busy, onContinue, onCancel }: {
  appName: string;
  busy: boolean;
  onContinue: () => void;
  onCancel: () => void;
}) {
  return <>
    <p>Your encryption key is unlocked. Tap below to return to <strong>{appName}</strong>.</p>
    <div className="action-row" style={{ marginTop: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
      <button type="button" className="primary-btn" disabled={busy} onClick={onContinue}>
        {busy ? 'Opening app…' : `Continue to ${appName}`}
      </button>
      <button type="button" className="secondary-btn" disabled={busy} onClick={onCancel}>
        Cancel sign-in
      </button>
    </div>
  </>;
}

/** Synchronous <a href> fallback if tap-js navigation stayed inside Custom Tabs. */
export function NativeFallback({ state }: { state: NativeFallbackState }) {
  switch (state.kind) {
    case 'expired':
      return <div className="alert-box error" role="alert">
        <p>Sign-in timed out. Return to <strong>{state.appName}</strong> and try again.</p>
      </div>;
    case 'timed':
      return <>
        <p>If <strong>{state.appName}</strong> did not open automatically, tap below within {state.remainingSec}s.</p>
        <div className="action-row" style={{ marginTop: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          <a className="primary-btn" href={state.target}>{state.actionLabel}</a>
        </div>
      </>;
    case 'untimed':
      return <>
        <p>Tap below to return to <strong>{state.appName}</strong>.</p>
        <div className="action-row" style={{ marginTop: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          <a className="primary-btn" href={state.target}>{state.actionLabel}</a>
        </div>
      </>;
    default: {
      const _exhaustive: never = state;
      return _exhaustive;
    }
  }
}

/**
 * /keyring-handoff: browser-bound step during OIDC authorization with `keyring_pk`.
 * Unlocks the member's zero-knowledge suite keyring (automatically on a trusted
 * browser, or interactively via passkey PRF / transfer / Emergency Kit), seals the
 * target app's subkey to the app's ephemeral P-256 key, binds it to the fresh
 * authorization code, and returns it strictly in the callback URL fragment.
 */
export function KeyringHandoff({ user }: { user: User }) {
  // An export-only session only reads (Vault keyring design §5.4): it unlocks with a trusted
  // browser, KYR1 or a PRF passkey and never trusts this browser, sets up, provisions or steps up.
  const exportOnly = user.enrollment?.exportOnly === true;
  const interaction = useRef(new URLSearchParams(window.location.search).get('interaction') ?? '').current;
  const [stage, setStage] = useState<Stage>(interaction ? 'loading' : 'fatal');
  const [details, setDetails] = useState<KeyringHandoffDetails | null>(null);
  const [prfAvailable, setPrfAvailable] = useState(false);
  const [trustBrowser, setTrustBrowser] = useState(!exportOnly);
  const [recoveryInput, setRecoveryInput] = useState('');
  const [pendingTransfer, setPendingTransfer] = useState<PendingTransfer | null>(null);
  const [setupCode, setSetupCode] = useState<string | null>(null);
  const [setupConfirm, setSetupConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [restart, setRestart] = useState<string | null>(null);
  const [nativePending, setNativePending] = useState<NativePending | null>(null);
  const [nativeFallback, setNativeFallback] = useState<NativeFallbackState | null>(null);
  const [error, setError] = useState<string | null>(
    interaction ? null : 'This sign-in link is missing its handoff token. Return to the application and sign in again.',
  );

  const rootRef = useRef<Uint8Array<ArrayBuffer> | undefined>(undefined);
  const setupRootRef = useRef<Uint8Array<ArrayBuffer> | undefined>(undefined);
  const setupRecoveryRef = useRef<Uint8Array<ArrayBuffer> | undefined>(undefined);
  const nativeSubkeyRef = useRef<Uint8Array<ArrayBuffer> | undefined>(undefined);
  const interactionDeadlineMsRef = useRef<number | null>(null);
  const transferRef = useRef<PendingTransfer | null>(null);
  // This browser's device capability, once a device wrapper unlocked or was created here.
  const capabilityRef = useRef<string | undefined>(undefined);
  transferRef.current = pendingTransfer;
  const stepUp = useStepUp();

  const clearSecrets = () => {
    rootRef.current?.fill(0);
    rootRef.current = undefined;
    setupRootRef.current?.fill(0);
    setupRootRef.current = undefined;
    setupRecoveryRef.current?.fill(0);
    setupRecoveryRef.current = undefined;
    nativeSubkeyRef.current?.fill(0);
    nativeSubkeyRef.current = undefined;
    wipeTransfer(transferRef.current);
  };

  useEffect(() => () => { clearSecrets(); }, []);

  useEffect(() => {
    if (nativeFallback?.kind !== 'timed') return;
    const id = window.setInterval(() => {
      setNativeFallback(prev => {
        if (prev?.kind !== 'timed') return prev;
        if (prev.remainingSec <= 1) return { kind: 'expired', appName: prev.appName };
        return { ...prev, remainingSec: prev.remainingSec - 1 };
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [nativeFallback?.kind]);

  useEffect(() => {
    if (stage !== 'ready_native' || !nativePending) return;
    const deadline = interactionDeadlineMsRef.current ?? (Date.now() + nativePending.details.expires_in_ms);
    const remaining = Math.max(0, deadline - Date.now());
    const pendingDetails = nativePending.details;
    const id = window.setTimeout(() => {
      clearSecrets();
      setNativePending(null);
      setRestart(restartURL(pendingDetails));
      setError('This sign-in expired before you continued. Return to the app to try again.');
      setStage('restart');
    }, remaining);
    return () => window.clearTimeout(id);
  }, [stage, nativePending]);

  const navigateOrFallback = (target: string, appName: string, timed: boolean, actionLabel: string, nativeCallback = details?.native_callback ?? false) => {
    if (nativeCallback) {
      setNativeFallback(timed
        ? { kind: 'timed', target, appName, actionLabel, remainingSec: NATIVE_FALLBACK_TTL_SEC }
        : { kind: 'untimed', target, appName, actionLabel });
      setStage('native_fallback');
    }
    window.location.replace(target);
  };

  const finishWithSubkey = async (
    current: KeyringHandoffDetails,
    context: RingContext,
    keyVersion: number,
    subkey: Uint8Array<ArrayBuffer>,
  ) => {
    if (current.native_callback) {
      const deadline = interactionDeadlineMsRef.current ?? (Date.now() + current.expires_in_ms);
      if (deadline <= Date.now()) {
        subkey.fill(0);
        clearSecrets();
        setNativePending(null);
        setRestart(restartURL(current));
        setError('This sign-in expired before you continued. Return to the app to try again.');
        setStage('restart');
        return;
      }
      // Hold the unwrapped subkey in memory and mint the 60 s OAuth code on user tap (tap-js).
      nativeSubkeyRef.current?.fill(0);
      nativeSubkeyRef.current = new Uint8Array(subkey);
      subkey.fill(0);
      setNativePending({ kind: 'subkey', details: current, context, keyVersion });
      setStage('ready_native');
      return;
    }
    try {
      await finish(async done => {
        const sealed = await sealHandoffKey({
          context,
          client: current.client_id,
          version: keyVersion,
          code: done.code,
          redirect_uri: done.redirect_uri,
          recipient_key: current.keyring_pk,
          nonce: current.nonce,
        }, subkey);
        return buildHandoffRedirectURL(done.redirect_uri, done.code, done.state, {
          ...sealed,
          key_version: keyVersion,
          keyring_version: context.keyring_version,
        });
      });
    } finally {
      subkey.fill(0);
    }
  };

  // Completes the interaction and redirects. A failure never throws: it wipes all key
  // material and leaves a stage with working controls (see HandoffRecovery).
  const finish = async (
    build: (done: KeyringHandoffCompletion) => Promise<string> | string,
    withCapability = true,
    nativeAppName?: string,
    nativeCallback?: boolean,
  ) => {
    setStage('redirecting');
    const outcome = await finishHandoff(() => completeHandoff(interaction, withCapability ? capabilityRef.current : undefined), build);
    clearSecrets();
    setNativePending(null);
    if (outcome.kind === 'redirect') {
      const appName = nativeAppName ?? details?.app_name ?? 'the app';
      navigateOrFallback(outcome.target, appName, true, `Open ${appName}`, nativeCallback ?? details?.native_callback ?? false);
      return;
    }
    setPendingTransfer(null);
    setSetupCode(null);
    setError(errorMessage(outcome.error, 'Could not complete sign-in.'));
    if (outcome.kind === 'restart') setRestart(outcome.restart);
    setStage(outcome.kind);
  };

  const completeNativeTap = () => {
    const pending = nativePending;
    const held = nativeSubkeyRef.current;
    if (!pending || !held) return;
    const subkeyCopy = new Uint8Array(held);
    void run(async () => {
      try {
        await finish(async done => {
          const sealed = await sealHandoffKey({
            context: pending.context,
            client: pending.details.client_id,
            version: pending.keyVersion,
            code: done.code,
            redirect_uri: done.redirect_uri,
            recipient_key: pending.details.keyring_pk,
            nonce: pending.details.nonce,
          }, subkeyCopy);
          return buildHandoffRedirectURL(done.redirect_uri, done.code, done.state, {
            ...sealed,
            key_version: pending.keyVersion,
            keyring_version: pending.context.keyring_version,
          });
        }, true, pending.details.app_name, pending.details.native_callback);
      } finally {
        subkeyCopy.fill(0);
      }
    });
  };

  // Hosted first open: create v1 with the device capability and no prompt. False means the
  // server wants proof it did not get (403/404): fall back to the step-up screen.
  const autoProvision = async (current: KeyringHandoffDetails, root: Uint8Array<ArrayBuffer>, context: RingContext) => {
    const capability = capabilityRef.current;
    if (!hosted || !capability) return false;
    const wrapped = await newWrappedAppKey({ context, client: current.client_id, version: 1 }, root);
    try {
      await provisionApp(interaction, { keyring_version: context.keyring_version, key_version: 1, sealed: wrapped.sealed }, capability);
    } catch (err) {
      wrapped.subkey.fill(0);
      if (err instanceof ApiError && (err.status === 403 || err.status === 404)) return false;
      if (err instanceof ApiError && err.status === 409) {
        // A key was committed meanwhile, or the slot is revoked: read it once, never retry.
        const fresh = await loadHandoff(interaction);
        interactionDeadlineMsRef.current = Date.now() + fresh.expires_in_ms;
        if (fresh.app_key && fresh.app_key.sealed !== '') {
          const subkey = await unwrapAppKey({ context, client: fresh.client_id, version: fresh.app_key.key_version }, root, fresh.app_key.sealed);
          root.fill(0);
          await finishWithSubkey(fresh, context, fresh.app_key.key_version, subkey);
        } else {
          root.fill(0);
          setStage('locked');
        }
        return true;
      }
      throw err;
    }
    root.fill(0);
    await finishWithSubkey(current, context, 1, wrapped.subkey);
    return true;
  };

  const deliverOrProvision = async (current: KeyringHandoffDetails, root: Uint8Array<ArrayBuffer>, context: RingContext) => {
    const appKey = current.app_key;
    // A revoked slot is permanently locked at launch: no re-provision, no rotation. An
    // export-only session never provisions, so a missing key locks it too.
    if (hosted && appKey?.sealed === '' || exportOnly && !appKey?.sealed) {
      root.fill(0);
      setStage('locked');
      return;
    }
    if (!appKey && await autoProvision(current, root, context)) return;
    if (appKey && appKey.sealed !== '') {
      let subkey: Uint8Array<ArrayBuffer>;
      try {
        subkey = await unwrapAppKey(
          { context, client: current.client_id, version: appKey.key_version },
          root,
          appKey.sealed,
        );
      } finally {
        root.fill(0);
      }
      await finishWithSubkey(current, context, appKey.key_version, subkey);
      return;
    }
    rootRef.current?.fill(0);
    rootRef.current = root;
    setDetails({ ...current, keyring_version: context.keyring_version });
    setStage('provision_app');
  };

  useEffect(() => {
    if (!interaction) return;
    let active = true;
    (async () => {
      try {
        const [loaded, prfOk] = await Promise.all([loadHandoff(interaction), keyringPRFAvailable().catch(() => false)]);
        if (!active) return;
        interactionDeadlineMsRef.current = Date.now() + loaded.expires_in_ms;
        setDetails(loaded);
        setPrfAvailable(prfOk);

        if (loaded.keyring_version === '') {
          setStage(exportOnly ? 'locked' : 'setup_keyring');
          return;
        }

        const context = ringContextFrom(loaded);
        const deviceWrappers = loaded.wrappers.filter((w): w is Extract<WrapperInfo, { kind: 'device' }> => w.kind === 'device');
        const local = await findKeyringDevice(context, deviceWrappers.map(w => w.id)).catch(() => undefined);
        if (!active) return;

        if (local) {
          const info = deviceWrappers.find(w => w.id === local.id);
          if (info) {
            try {
              const sealed = await fetchWrapper(info, local.capability);
              capabilityRef.current = local.capability;
              const root = await unwrapRoot({ context, id: info.id, kind: 'device' }, local.secret, sealed);
              if (!active) { root.fill(0); return; }
              await deliverOrProvision(loaded, root, context);
              return;
            } catch (err) {
              if (err instanceof ApiError && err.status === 404) {
                await forgetKeyringDevice(local.id).catch(() => {});
              }
            }
          }
        }
        if (active) setStage('unlock');
      } catch (err) {
        if (!active) return;
        setError(errorMessage(err, 'This keyring handoff could not be loaded. Return to the application and try again.'));
        // On a retry the app's redirect is known: a spent interaction can still restart.
        setRestart(details ? restartURL(details) : null);
        setStage('fatal');
      }
    })();
    return () => { active = false; };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [interaction, attempt]);

  // The interaction is still live: load it again (auto-unlocks on a trusted browser).
  const retry = () => {
    setError(null);
    setStage('loading');
    setAttempt(n => n + 1);
  };

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      if (!isCancelled(err)) setError(errorMessage(err, 'Could not complete keyring handoff.'));
    } finally {
      setBusy(false);
    }
  };

  const maybeTrustThisBrowser = async (context: RingContext, root: Uint8Array<ArrayBuffer>) => {
    if (!trustBrowser) return;
    try {
      const created = await createKeyringDevice(context, root);
      capabilityRef.current = created.device.capability;
      try {
        const token = await stepUp.requestGrant(`Trust this browser for ${user.username}'s suite keyring`, `POST ${ringPaths.wrappers}`);
        await writeRing(ringPaths.wrappers, 'POST', { keyring_version: context.keyring_version, wrapper: created.wrapper }, token);
      } catch (err) {
        await forgetKeyringDevice(created.device.id).catch(() => {});
        capabilityRef.current = undefined;
        if (!isCancelled(err)) throw err;
      }
    } catch (err) {
      if (!isCancelled(err)) throw err;
    }
  };

  const handleUnlockedRoot = async (current: KeyringHandoffDetails, root: Uint8Array<ArrayBuffer>) => {
    const context = ringContextFrom(current);
    try {
      if (!exportOnly) await maybeTrustThisBrowser(context, root);
      await deliverOrProvision(current, root, context);
    } catch (err) {
      if (rootRef.current !== root) root.fill(0);
      throw err;
    }
  };

  const unlockWithPRF = () => {
    if (!details) return;
    const prfWrappers = details.wrappers.filter((w): w is Extract<WrapperInfo, { kind: 'prf' }> => w.kind === 'prf');
    if (prfWrappers.length === 0) return;
    void run(async () => {
      const context = ringContextFrom(details);
      let lastErr: unknown;
      for (const wrapper of prfWrappers) {
        try {
          const material = await getKeyringPasskey(credentialBytes(wrapper.credential_id));
          const sealed = await fetchWrapper(wrapper);
          const root = await unwrapRoot({ context, id: wrapper.id, kind: 'prf' }, material, sealed);
          await handleUnlockedRoot(details, root);
          return;
        } catch (err) {
          lastErr = err;
        }
      }
      throw lastErr instanceof Error ? lastErr : new Error('Could not unlock with passkey.');
    });
  };

  const unlockWithRecovery = (e: React.FormEvent) => {
    e.preventDefault();
    if (!details) return;
    const recovery = details.wrappers.find(w => w.kind === 'recovery');
    if (!recovery) return;
    void run(async () => {
      const context = ringContextFrom(details);
      const secret = parseRecoveryKey(recoveryInput);
      const material = await importKeyringSecret(secret).finally(() => secret.fill(0));
      const sealed = await fetchWrapper(recovery);
      const root = await unwrapRoot({ context, id: recovery.id, kind: 'recovery' }, material, sealed);
      setRecoveryInput('');
      await handleUnlockedRoot(details, root);
    });
  };

  const startTransfer = () => {
    if (!details) return;
    void run(async () => {
      const context = ringContextFrom(details);
      const next = await newTransfer(context);
      try {
        await writeRing(ringPaths.transfers, 'POST', { keyring_version: context.keyring_version, id: next.id, ...next.request });
      } catch (err) {
        wipeTransfer(next);
        throw err;
      }
      wipeTransfer(pendingTransfer);
      setPendingTransfer(next);
    });
  };

  const finishTransfer = () => {
    if (!details || !pendingTransfer) return;
    const active = pendingTransfer;
    void run(async () => {
      const context = ringContextFrom(details);
      const response = await claimApproved(() => claimTransfer(active.id));
      let root: Uint8Array<ArrayBuffer>;
      try {
        root = await openTransfer(context, active, response);
      } finally {
        wipeTransfer(active);
        setPendingTransfer(null);
      }
      await handleUnlockedRoot(details, root);
    });
  };

  const cancelPendingTransfer = () => {
    if (!pendingTransfer) return;
    const active = pendingTransfer;
    void run(async () => {
      await writeRing(ringPaths.transfer(active.id), 'DELETE').catch(() => {});
      wipeTransfer(active);
      setPendingTransfer(null);
    });
  };

  const beginKeyringSetup = () => {
    setupRootRef.current?.fill(0);
    setupRecoveryRef.current?.fill(0);
    setupRootRef.current = newKeyringSecret();
    setupRecoveryRef.current = newKeyringSecret();
    setSetupCode(formatRecoveryKey(setupRecoveryRef.current));
    setSetupConfirm('');
    setError(null);
  };

  const completeKeyringSetup = (e: React.FormEvent) => {
    e.preventDefault();
    if (!details || !setupRootRef.current || !setupRecoveryRef.current || !setupCode) return;
    if (setupConfirm.trim().toUpperCase() !== setupCode) {
      setError('Re-enter the exact Emergency Kit key above to confirm you saved it.');
      return;
    }
    const root = setupRootRef.current;
    const recoveryBytes = setupRecoveryRef.current;
    void run(async () => {
      const version = crypto.randomUUID();
      const context = ringContextFrom(details, version);
      const createdDevice = await createKeyringDevice(context, root);
      const recoveryID = crypto.randomUUID();
      const recoveryMaterial = await importKeyringSecret(recoveryBytes);
      const recoverySealed = await wrapRoot({ context, id: recoveryID, kind: 'recovery' }, recoveryMaterial, root);
      try {
        const token = await stepUp.requestGrant('Initialize your suite keyring', `POST ${ringPaths.status}`);
        await writeRing(ringPaths.status, 'POST', {
          keyring_version: version,
          org_id: context.org_id,
          user_id: context.user_id,
          device: createdDevice.wrapper,
          recovery: { id: recoveryID, kind: 'recovery', sealed: recoverySealed },
        }, token);
      } catch (err) {
        await forgetKeyringDevice(createdDevice.device.id).catch(() => {});
        throw err;
      }
      setupRecoveryRef.current?.fill(0);
      setupRecoveryRef.current = undefined;
      setSetupCode(null);
      setSetupConfirm('');

      const updatedDetails: KeyringHandoffDetails = {
        ...details,
        keyring_version: version,
        wrappers: [
          { id: createdDevice.device.id, kind: 'device' },
          { id: recoveryID, kind: 'recovery' },
        ],
        app_key: null,
      };
      setupRootRef.current = undefined;
      rootRef.current = root;
      setDetails(updatedDetails);
      setStage('provision_app');
    });
  };

  const provisionAppKey = () => {
    if (!details || !rootRef.current) return;
    const root = rootRef.current;
    const context = ringContextFrom(details);
    const nextVersion = details.app_key ? details.app_key.key_version + 1 : 1;
    void run(async () => {
      const wrapped = await newWrappedAppKey(
        { context, client: details.client_id, version: nextVersion },
        root,
      );
      try {
        const token = await stepUp.requestGrant(
          `Create an encryption key for ${details.app_name}`,
          `PUT ${ringPaths.app(details.client_id)}`,
        );
        await saveAppKey(details.client_id, { keyring_version: context.keyring_version, key_version: nextVersion, sealed: wrapped.sealed }, token);
      } catch (err) {
        wrapped.subkey.fill(0);
        throw err;
      }
      await finishWithSubkey(details, context, nextVersion, wrapped.subkey);
    });
  };

  const continueWithoutKey = () => {
    // No key is delivered on this path, so it never presents the capability.
    void run(() => finish(done => buildHandoffRedirectURL(done.redirect_uri, done.code, done.state), false));
  };

  const handleCancel = () => {
    void run(async () => {
      if (pendingTransfer) {
        await writeRing(ringPaths.transfer(pendingTransfer.id), 'DELETE').catch(() => {});
      }
      const cancelled = await cancelHandoff(interaction);
      clearSecrets();
      setNativePending(null);
      const target = buildHandoffErrorURL(
        cancelled.redirect_uri,
        cancelled.state,
        'access_denied',
        'Keyring handoff was cancelled',
      );
      const appName = details?.app_name ?? 'the app';
      navigateOrFallback(target, appName, false, `Return to ${appName}`);
    });
  };

  const hasPRF = prfAvailable && (details?.wrappers.some(w => w.kind === 'prf') ?? false);
  const hasRecovery = details?.wrappers.some(w => w.kind === 'recovery') ?? false;

  if (hosted && !error && !stepUp.stepUpPrompt && (stage === 'loading' || stage === 'redirecting')) {
    return <LoginLoader />;
  }

  return <AuthFrame>
    {stepUp.stepUpPrompt}
    <h2>{details ? `Continue to ${details.app_name}` : 'Suite keyring'}</h2>
    <CodeNotVerified />

    {error && <div className="alert-box error" role="alert"><p>{error}</p></div>}

    {stage === 'loading' && <p>Unlocking your encryption key…</p>}

    {stage === 'ready_native' && details && (
      <NativeReady appName={details.app_name} busy={busy} onContinue={completeNativeTap} onCancel={handleCancel} />
    )}

    {stage === 'native_fallback' && nativeFallback && (
      <NativeFallback state={nativeFallback} />
    )}

    {stage === 'redirecting' && <p>Completing sign-in to <strong>{details?.app_name ?? 'the application'}</strong>…</p>}

    {(stage === 'retry' || stage === 'restart' || stage === 'fatal') && (
      <HandoffRecovery
        stage={stage === 'retry' ? 'retry' : 'restart'}
        busy={busy}
        restart={restart}
        nativeCallback={details?.native_callback === true}
        appName={details?.app_name}
        onRetry={retry}
        onCancel={handleCancel}
      />
    )}

    {stage === 'locked' && details && (
      <>
        <p><strong>{details.app_name}</strong> is locked: {exportOnly
          ? 'this export session can only use an encryption key that already exists.'
          : 'its encryption key was revoked and cannot be replaced.'}</p>
        <div className="action-row" style={{ marginTop: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          <button type="button" className="secondary-btn" disabled={busy} onClick={continueWithoutKey}>Continue without encryption key</button>
          <button type="button" className="secondary-btn" disabled={busy} onClick={handleCancel}>Cancel sign-in</button>
        </div>
      </>
    )}

    {stage === 'provision_app' && details && (
      <>
        <p>
          <strong>{details.app_name}</strong> needs a dedicated encryption key wrapped by your suite keyring.
          Your key is generated in this browser and never readable by the server.
        </p>
        <div className="action-row" style={{ marginTop: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          <button type="button" className="primary-btn" disabled={busy} onClick={provisionAppKey}>
            {busy ? 'Creating key…' : `Enable encryption for ${details.app_name}`}
          </button>
          <button type="button" className="secondary-btn" disabled={busy} onClick={continueWithoutKey}>
            Continue without encryption key
          </button>
          <button type="button" className="secondary-btn" disabled={busy} onClick={handleCancel}>
            Cancel sign-in
          </button>
        </div>
      </>
    )}

    {stage === 'setup_keyring' && details && (
      <>
        {!setupCode ? (
          <>
            <p>
              <strong>{details.app_name}</strong> uses your zero-knowledge suite keyring so one Emergency Kit protects
              all of your encrypted apps.
            </p>
            <div className="action-row" style={{ marginTop: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              <button type="button" className="primary-btn" disabled={busy} onClick={beginKeyringSetup}>
                Set up suite keyring
              </button>
              <button type="button" className="secondary-btn" disabled={busy} onClick={continueWithoutKey}>
                Continue without encryption key
              </button>
              <button type="button" className="secondary-btn" disabled={busy} onClick={handleCancel}>
                Cancel sign-in
              </button>
            </div>
          </>
        ) : (
          <form onSubmit={completeKeyringSetup}>
            <p>
              Save your <strong>Emergency Kit</strong> before continuing. {names.account} never stores this key and cannot
              recover it if you lose access to all trusted browsers.
            </p>
            <div className="alert-box" style={{ wordBreak: 'break-all' }}>
              <code className="font-mono">{setupCode}</code>
            </div>
            <div className="action-row" style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem' }}>
              <button type="button" className="secondary-btn" onClick={() => downloadKit(`${names.account} Suite Emergency Kit\nAccount: ${user.username}\n\n${setupCode}\n`)}>
                Download kit
              </button>
              <button type="button" className="secondary-btn" onClick={() => window.print()}>
                Print
              </button>
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="handoff-kit-confirm">Confirm Emergency Kit</label>
              <input
                id="handoff-kit-confirm"
                className="form-input font-mono"
                autoComplete="off"
                spellCheck={false}
                required
                placeholder="KYR1-..."
                value={setupConfirm}
                disabled={busy}
                onChange={e => setSetupConfirm(e.target.value)}
              />
            </div>
            <div className="action-row" style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              <button type="submit" className="primary-btn" disabled={busy || !setupConfirm.trim()}>
                {busy ? 'Setting up…' : 'Save keyring & continue'}
              </button>
              <button type="button" className="secondary-btn" disabled={busy} onClick={continueWithoutKey}>
                Continue without encryption key
              </button>
            </div>
          </form>
        )}
      </>
    )}

    {stage === 'unlock' && details && (
      <>
        <p>
          Unlock your suite keyring to sign in to <strong>{details.app_name}</strong> as <strong>{user.username}</strong>.
        </p>

        {!exportOnly && <label className="form-checkbox" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', margin: '0.75rem 0' }}>
          <input type="checkbox" checked={trustBrowser} disabled={busy} onChange={e => setTrustBrowser(e.target.checked)} />
          <span>Trust this browser for future sign-ins</span>
        </label>}

        {hasPRF && (
          <div style={{ marginBottom: '1rem' }}>
            <button type="button" className="primary-btn" style={{ width: '100%' }} disabled={busy} onClick={unlockWithPRF}>
              Unlock with passkey
            </button>
          </div>
        )}

        {!exportOnly && <div style={{ marginBottom: '1rem' }}>
          {!pendingTransfer ? (
            <button type="button" className="secondary-btn" style={{ width: '100%' }} disabled={busy} onClick={startTransfer}>
              Approve from another trusted browser
            </button>
          ) : (
            <TransferRequest code={transferCode(pendingTransfer)} busy={busy} onFinish={finishTransfer} onCancel={cancelPendingTransfer} />
          )}
        </div>}

        {hasRecovery && (
          <form onSubmit={unlockWithRecovery} style={{ marginBottom: '1rem' }}>
            <div className="form-group">
              <label className="form-label" htmlFor="handoff-recovery">Or enter your Emergency Kit</label>
              <input
                id="handoff-recovery"
                className="form-input font-mono"
                autoComplete="off"
                spellCheck={false}
                placeholder="KYR1-..."
                value={recoveryInput}
                disabled={busy}
                onChange={e => setRecoveryInput(e.target.value)}
              />
            </div>
            <button type="submit" className={hasPRF ? 'secondary-btn' : 'primary-btn'} style={{ width: '100%' }} disabled={busy || !recoveryInput.trim()}>
              Unlock with Emergency Kit
            </button>
          </form>
        )}

        <div className="action-row" style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginTop: '0.75rem' }}>
          <button type="button" className="secondary-btn" disabled={busy} onClick={continueWithoutKey}>
            Continue without encryption key
          </button>
          <button type="button" className="secondary-btn" disabled={busy} onClick={handleCancel}>
            Cancel sign-in
          </button>
        </div>
      </>
    )}
  </AuthFrame>;
}
