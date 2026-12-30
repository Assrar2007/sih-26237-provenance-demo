import type { EntryVerificationState } from '../../core/types';
import type { Tone } from '../components';

export function statusTone(state: EntryVerificationState | undefined): Tone {
  if (!state) return 'neutral';
  return state === 'verified' ? 'good' : state === 'chain-break' ? 'warn' : 'bad';
}

export function statusLabel(state: EntryVerificationState | undefined): string {
  if (!state) return 'checking';
  return { verified: 'verified', 'invalid-signature': 'bad signature', 'unknown-key': 'unknown key', 'chain-break': 'chain break' }[state];
}
