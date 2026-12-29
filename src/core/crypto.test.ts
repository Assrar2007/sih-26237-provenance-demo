import { beforeAll, describe, expect, it } from 'vitest';
import { PDFDocument } from 'pdf-lib';
import {
  createDecryptionEvent,
  createDistribution,
  createIdentity,
  decryptDistribution,
  parseDistribution,
  publicIdentity,
  signEvent,
  verifyEventSignature,
} from './crypto';
import { canonicalJson, encoder, fromBase64, sha256Hex, toBase64 } from './encoding';
import { appendSignedEvent, validateLedger, verifyRecordedEvent } from './ledger';
import type { DistributionPackage, LocalIdentity } from './types';
import { applySessionWatermark, createSamplePdf, extractSessionWatermark } from './watermark';

describe('SIH 26237 local workflow', () => {
  let alice: LocalIdentity;
  let bob: LocalIdentity;
  let outsider: LocalIdentity;
  let samplePdf: Uint8Array;
  let distribution: DistributionPackage;

  beforeAll(async () => {
    [alice, bob, outsider] = await Promise.all([
      createIdentity('Synthetic Alice'),
      createIdentity('Synthetic Bob'),
      createIdentity('Synthetic Outsider'),
    ]);
    samplePdf = await createSamplePdf();
    distribution = await createDistribution('synthetic.pdf', samplePdf, [publicIdentity(alice), publicIdentity(bob)]);
  });

  it('encrypts once and allows only recipients with an envelope to decrypt', async () => {
    expect(distribution.envelopes).toHaveLength(2);
    expect(await decryptDistribution(distribution, alice)).toEqual(samplePdf);
    expect(await decryptDistribution(distribution, bob)).toEqual(samplePdf);
    await expect(decryptDistribution(distribution, outsider)).rejects.toThrow('no envelope');
  });

  it('rejects wrong decapsulation keys and modified ciphertext', async () => {
    const wrongKey = { ...alice, kemSecretKey: bob.kemSecretKey };
    await expect(decryptDistribution(distribution, wrongKey)).rejects.toThrow('authentication failed');
    const damaged = fromBase64(distribution.ciphertext);
    damaged[damaged.length - 1] ^= 1;
    await expect(decryptDistribution({ ...distribution, ciphertext: toBase64(damaged) }, alice))
      .rejects.toThrow('authentication failed');
  });

  it('signs canonical ML-DSA events and rejects mutations or invalid ledger entries', async () => {
    const commitment = await sha256Hex(encoder.encode('SIH26237-test-token'));
    const event = createDecryptionEvent(distribution, alice, commitment, 1);
    const signature = signEvent(event, alice);
    expect(verifyEventSignature(event, signature, fromBase64(alice.signaturePublicKey))).toBe(true);
    expect(verifyEventSignature({ ...event, sequence: 2 }, signature, fromBase64(alice.signaturePublicKey))).toBe(false);
    expect(canonicalJson({ z: 2, a: 1 })).toBe(canonicalJson({ a: 1, z: 2 }));

    const entry = await appendSignedEvent(event, signature, publicIdentity(alice), []);
    expect(await validateLedger([entry], [publicIdentity(alice)])).toMatchObject({ valid: true, checkedEntries: 1 });
    expect(await verifyRecordedEvent(event, [entry], [publicIdentity(alice)])).toMatchObject({
      status: 'verified',
      ledgerValid: true,
      signatureValid: true,
    });
    expect(await verifyRecordedEvent(event, [{ ...entry, signature: 'not-base64' }], [publicIdentity(alice)]))
      .toMatchObject({ status: 'invalid-signature', signatureValid: false });
    const modified = { ...entry, event: { ...event, sequence: 7 } };
    expect((await validateLedger([modified], [publicIdentity(alice)])).valid).toBe(false);
    const damagedSignature = new Uint8Array(signature);
    damagedSignature[0] ^= 1;
    const damagedEntry = { ...entry, signature: toBase64(damagedSignature) };
    expect((await validateLedger([damagedEntry], [publicIdentity(alice)])).valid).toBe(false);
    await expect(appendSignedEvent(event, signature, publicIdentity(alice), [damagedEntry]))
      .rejects.toThrow('Existing ledger is invalid');
    await expect(appendSignedEvent({ ...event, eventId: 'f'.repeat(32), sequence: 2 }, signature, publicIdentity(alice), [entry]))
      .rejects.toThrow('Invalid ML-DSA signature');
  });

  it('reports unknown signing keys and malformed package profiles', async () => {
    expect(parseDistribution(JSON.stringify(distribution))).toMatchObject({
      documentId: distribution.documentId,
      envelopes: [{ recipientKeyId: alice.keyId }, { recipientKeyId: bob.keyId }],
    });
    const event = createDecryptionEvent(distribution, alice, 'a'.repeat(64), 1);
    const entry = await appendSignedEvent(event, signEvent(event, alice), publicIdentity(alice), []);
    expect(await verifyRecordedEvent(event, [entry], [])).toMatchObject({ status: 'unknown-key' });
    const malformed = { ...distribution, algorithmProfile: { ...distribution.algorithmProfile, kem: 'Kyber-768' } };
    expect(() => parseDistribution(JSON.stringify(malformed))).toThrow('unsupported algorithm profile');
  });

  it('rejects revoked recipients and reports ambiguous PDF markers', async () => {
    const revoked = { ...publicIdentity(alice), revoked: true };
    await expect(createDistribution('synthetic.pdf', samplePdf, [revoked])).rejects.toThrow('Revoked');
    await expect(createDistribution('synthetic.pdf', samplePdf, [{ ...publicIdentity(alice), keyId: '0'.repeat(24) }]))
      .rejects.toThrow('fingerprint does not match');
    await expect(decryptDistribution(distribution, { ...alice, revoked: true })).rejects.toThrow('revoked');

    const marked = await applySessionWatermark(samplePdf);
    const pdf = await PDFDocument.load(marked.bytes);
    pdf.setKeywords([marked.token, `SIH26237-${'A'.repeat(32)}`]);
    await expect(extractSessionWatermark(await pdf.save())).rejects.toThrow('ambiguous');
  });

  it('embeds an extractable PDF marker that survives reopen and re-save', async () => {
    const result = await applySessionWatermark(samplePdf);
    expect(result.token).toMatch(/^SIH26237-[A-F0-9]{32}$/);
    expect(await extractSessionWatermark(result.bytes)).toBe(result.token);
    const reopened = await PDFDocument.load(result.bytes);
    const resaved = await reopened.save();
    expect(await extractSessionWatermark(resaved)).toBe(result.token);
    expect(await extractSessionWatermark(samplePdf)).toBeNull();
    const second = await applySessionWatermark(samplePdf);
    expect(second.token).not.toBe(result.token);
  });
});
