import { randomId } from './encoding';
import type { KeyLifecycleEvent, PublicIdentity } from './types';

/**
 * Key lifecycle history is an append-only local log kept separately from the
 * signed decryption ledger, so revoking a key never rewrites a historical
 * signed event. It is NOT signed and is no stronger than browser storage.
 */
export function lifecycleEvent(identity: Pick<PublicIdentity, 'keyId' | 'label'>, action: KeyLifecycleEvent['action'], at = new Date().toISOString()): KeyLifecycleEvent {
  return { schema: 'sih26237.key-lifecycle.v1', id: randomId(8), keyId: identity.keyId, label: identity.label, action, at };
}

export function historyForKey(events: KeyLifecycleEvent[], keyId: string): KeyLifecycleEvent[] {
  return events.filter((event) => event.keyId === keyId).sort((a, b) => a.at.localeCompare(b.at));
}

/** Was the key revoked at a given instant according to the local lifecycle log? */
export function wasRevokedAt(events: KeyLifecycleEvent[], keyId: string, instant: string): boolean {
  let revoked = false;
  for (const event of historyForKey(events, keyId)) {
    if (event.at > instant) break;
    if (event.action === 'revoked') revoked = true;
    if (event.action === 'reauthorized' || event.action === 'enrolled') revoked = false;
  }
  return revoked;
}
