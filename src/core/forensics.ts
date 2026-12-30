import { sha256Hex } from './encoding';
import { verifyRecordedEvent } from './ledger';
import { extractSessionWatermark } from './watermark';
import type { LedgerEntry, PublicIdentity, VerificationReport } from './types';

export const ATTRIBUTION_CAVEAT =
  'A valid key signature associates this event with the enrolled public key; it does not identify the person who used the key or caused a leak.';
export const WATERMARK_CAVEAT =
  'The marker is a visible footer plus a PDF Keywords metadata token. It can be removed, stripped, transferred, or copied; interpret any match with chain-of-custody and key-custody evidence.';

export type ForensicResult = VerificationReport & { fileDigest: string; extraction: 'found' | 'missing' | 'ambiguous' | 'unreadable' };

/** Extract the metadata marker from PDF bytes and check it against the local ledger. */
export async function inspectPdf(
  pdfBytes: Uint8Array,
  ledger: LedgerEntry[],
  identities: PublicIdentity[],
  chainValid: boolean,
): Promise<ForensicResult> {
  const fileDigest = await sha256Hex(pdfBytes);
  const base = { fileDigest, matchedEvent: null, signatureValid: null } as const;
  let token: string | null;
  try {
    token = await extractSessionWatermark(pdfBytes);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'PDF could not be parsed.';
    if (message.includes('ambiguous')) {
      return { ...base, status: 'multiple-match', extraction: 'ambiguous', token: null, ledgerValid: chainValid, warnings: ['The PDF metadata contains more than one distinct session marker. The result is ambiguous and must not be attributed to any single event.'] };
    }
    return { ...base, status: 'no-match', extraction: 'unreadable', token: null, ledgerValid: chainValid, warnings: [`The file could not be parsed as a PDF: ${message}`] };
  }
  if (!token) {
    return { ...base, status: 'no-match', extraction: 'missing', token: null, ledgerValid: chainValid, warnings: ['No supported session marker was found in PDF metadata. It may be missing or stripped (the visible footer alone is not machine-checked), or the PDF was not produced by this prototype.'] };
  }
  const commitment = await sha256Hex(new TextEncoder().encode(token));
  const matches = ledger.filter((item) => item.event.watermarkCommitment === commitment);
  if (matches.length > 1) {
    return { ...base, status: 'multiple-match', extraction: 'found', token, ledgerValid: false, warnings: [`The same marker commitment appears in ${matches.length} ledger events. The match is ambiguous and must not be attributed to one event.`] };
  }
  const entry = matches[0];
  if (!entry) {
    return { ...base, status: 'no-match', extraction: 'found', token, ledgerValid: chainValid, warnings: ['A marker was extracted, but no matching commitment exists in this local ledger.'] };
  }
  const result = await verifyRecordedEvent(entry.event, ledger, identities);
  const warnings = [ATTRIBUTION_CAVEAT, WATERMARK_CAVEAT];
  if (result.status !== 'verified') warnings.unshift(`Verification status: ${result.status.replaceAll('-', ' ')}.`);
  return { fileDigest, extraction: 'found', status: result.status, token, matchedEvent: entry.event, signatureValid: result.signatureValid, ledgerValid: result.ledgerValid, warnings };
}

/** Shows only the first and last characters of a sensitive correlation token. */
export function maskToken(token: string | null): string {
  if (!token) return '—';
  return token.length <= 16 ? '••••' : `${token.slice(0, 13)}…${token.slice(-4)}`;
}
