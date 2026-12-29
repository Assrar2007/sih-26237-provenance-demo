import {
  canonicalJson,
  encoder,
  fromBase64,
  randomId,
  sha256Hex,
  toArrayBuffer,
  toBase64,
} from './encoding';
import { pqcProvider } from './pqc/demoProvider';
import type {
  DecryptionEvent,
  DistributionPackage,
  LocalIdentity,
  PublicIdentity,
  RecipientEnvelope,
} from './types';

const MAX_FILE_BYTES = 20 * 1024 * 1024;
export async function createIdentity(label: string): Promise<LocalIdentity> {
  const safeLabel = label.trim();
  if (!safeLabel || safeLabel.length > 64) throw new Error('Enter an identity label up to 64 characters.');
  const kem = pqcProvider.generateKemKeyPair();
  const signature = pqcProvider.generateSignatureKeyPair();
  const publicBytes = new Uint8Array(kem.publicKey.length + signature.publicKey.length);
  publicBytes.set(kem.publicKey);
  publicBytes.set(signature.publicKey, kem.publicKey.length);
  const keyId = (await sha256Hex(publicBytes)).slice(0, 24);
  return {
    id: randomId(8),
    label: safeLabel,
    keyId,
    kemPublicKey: toBase64(kem.publicKey),
    signaturePublicKey: toBase64(signature.publicKey),
    kemSecretKey: kem.secretKey,
    signatureSecretKey: signature.secretKey,
    revoked: false,
    createdAt: new Date().toISOString(),
  };
}

export function publicIdentity(identity: LocalIdentity): PublicIdentity {
  const { kemSecretKey: _kemSecretKey, signatureSecretKey: _signatureSecretKey, ...publicRecord } = identity;
  return publicRecord;
}

export async function fingerprintPublicIdentity(identity: Pick<PublicIdentity, 'kemPublicKey' | 'signaturePublicKey'>): Promise<string> {
  const kemPublicKey = fromBase64(identity.kemPublicKey);
  const signaturePublicKey = fromBase64(identity.signaturePublicKey);
  const publicBytes = new Uint8Array(kemPublicKey.length + signaturePublicKey.length);
  publicBytes.set(kemPublicKey);
  publicBytes.set(signaturePublicKey, kemPublicKey.length);
  return (await sha256Hex(publicBytes)).slice(0, 24);
}

export async function createDistribution(
  fileName: string,
  pdfBytes: Uint8Array,
  recipients: PublicIdentity[],
): Promise<DistributionPackage> {
  if (!fileName.toLowerCase().endsWith('.pdf')) throw new Error('Only PDF documents are supported.');
  if (pdfBytes.length === 0 || pdfBytes.length > MAX_FILE_BYTES) throw new Error('PDF must be between 1 byte and 20 MiB.');
  if (new TextDecoder().decode(pdfBytes.subarray(0, 5)) !== '%PDF-') throw new Error('The selected file does not have a valid PDF header.');
  if (recipients.length === 0) throw new Error('Select at least one authorized recipient.');
  if (recipients.some((recipient) => recipient.revoked)) throw new Error('Revoked identities cannot receive a document.');
  const keyIds = new Set(recipients.map((recipient) => recipient.keyId));
  if (keyIds.size !== recipients.length) throw new Error('Recipient list contains a duplicate key.');
  const kemPublicKeys: Uint8Array[] = [];
  for (const recipient of recipients) {
    const kemPublicKey = fromBase64(recipient.kemPublicKey);
    if (kemPublicKey.length !== 1184 || fromBase64(recipient.signaturePublicKey).length !== 1952) {
      throw new Error(`Recipient ${recipient.keyId} has a malformed ML-KEM or ML-DSA public key.`);
    }
    if (await fingerprintPublicIdentity(recipient) !== recipient.keyId) {
      throw new Error(`Recipient ${recipient.keyId} public-key fingerprint does not match the registry.`);
    }
    kemPublicKeys.push(kemPublicKey);
  }

  const documentId = randomId(16);
  const originalDigest = await sha256Hex(pdfBytes);
  const dataNonce = crypto.getRandomValues(new Uint8Array(12));
  const contentKey = crypto.getRandomValues(new Uint8Array(32));
  try {
    const dataKey = await crypto.subtle.importKey('raw', toArrayBuffer(contentKey), 'AES-GCM', false, ['encrypt']);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(dataNonce), additionalData: toArrayBuffer(encoder.encode(documentId)) },
      dataKey,
      toArrayBuffer(pdfBytes),
    ));
    const envelopes: RecipientEnvelope[] = recipients.map((recipient) => ({
      recipientKeyId: recipient.keyId,
      kemCiphertext: '',
      wrapSalt: toBase64(crypto.getRandomValues(new Uint8Array(16))),
      wrapNonce: toBase64(crypto.getRandomValues(new Uint8Array(12))),
      wrappedContentKey: '',
    }));

    for (let index = 0; index < recipients.length; index += 1) {
      const recipient = recipients[index];
      const envelope = envelopes[index];
      const encapsulated = pqcProvider.encapsulate(kemPublicKeys[index]);
      envelope.kemCiphertext = toBase64(encapsulated.cipherText);
      let wrapKey: CryptoKey;
      try {
        wrapKey = await deriveWrapKey(encapsulated.sharedSecret, envelope.wrapSalt, documentId, recipient.keyId);
      } finally {
        encapsulated.sharedSecret.fill(0);
      }
      const wrapped = await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(fromBase64(envelope.wrapNonce)),
          additionalData: toArrayBuffer(encoder.encode(`${documentId}:${recipient.keyId}`)),
        },
        wrapKey,
        toArrayBuffer(contentKey),
      );
      envelope.wrappedContentKey = toBase64(new Uint8Array(wrapped));
    }

    return {
      version: 1,
      documentId,
      fileName,
      mediaType: 'application/pdf',
      originalDigest,
      algorithmProfile: {
        kem: 'ML-KEM-768',
        signature: 'ML-DSA-65',
        contentCipher: 'AES-256-GCM',
        keyDerivation: 'HKDF-SHA-256',
      },
      ciphertext: toBase64(ciphertext),
      dataNonce: toBase64(dataNonce),
      createdAt: new Date().toISOString(),
      envelopes,
    };
  } finally {
    contentKey.fill(0);
  }
}

export async function decryptDistribution(
  distribution: DistributionPackage,
  identity: LocalIdentity,
): Promise<Uint8Array> {
  if (identity.revoked) throw new Error('This identity has been revoked.');
  const envelope = distribution.envelopes.find((item) => item.recipientKeyId === identity.keyId);
  if (!envelope) throw new Error('This package has no envelope for the selected identity.');

  const sharedSecret = pqcProvider.decapsulate(fromBase64(envelope.kemCiphertext), identity.kemSecretKey);
  let contentKeyBytes: Uint8Array | null = null;
  try {
    const wrapKey = await deriveWrapKey(sharedSecret, envelope.wrapSalt, distribution.documentId, identity.keyId);
    try {
      const unwrapped = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(fromBase64(envelope.wrapNonce)),
          additionalData: toArrayBuffer(encoder.encode(`${distribution.documentId}:${identity.keyId}`)),
        },
        wrapKey,
        toArrayBuffer(fromBase64(envelope.wrappedContentKey)),
      );
      contentKeyBytes = new Uint8Array(unwrapped);
    } catch {
      throw new Error('Recipient key envelope authentication failed.');
    }
    const contentKey = await crypto.subtle.importKey('raw', toArrayBuffer(contentKeyBytes), 'AES-GCM', false, ['decrypt']);
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(fromBase64(distribution.dataNonce)),
        additionalData: toArrayBuffer(encoder.encode(distribution.documentId)),
      },
      contentKey,
      toArrayBuffer(fromBase64(distribution.ciphertext)),
    ));
    if (await sha256Hex(plaintext) !== distribution.originalDigest) {
      throw new Error('Decrypted document digest does not match the signed package metadata.');
    }
    return plaintext;
  } catch (error) {
    if (error instanceof Error && error.message.includes('digest')) throw error;
    throw new Error('Document authentication failed: wrong recipient key or modified ciphertext.');
  } finally {
    contentKeyBytes?.fill(0);
    sharedSecret.fill(0);
  }
}

export function createDecryptionEvent(
  distribution: DistributionPackage,
  identity: LocalIdentity,
  tokenCommitment: string,
  sequence: number,
): DecryptionEvent {
  return {
    schema: 'sih26237.decryption-event.v1',
    eventId: randomId(16),
    documentId: distribution.documentId,
    documentDigest: distribution.originalDigest,
    sessionId: randomId(16),
    watermarkCommitment: tokenCommitment,
    recipientKeyId: identity.keyId,
    algorithms: distribution.algorithmProfile,
    sequence,
    timestamp: new Date().toISOString(),
  };
}

export function signEvent(event: DecryptionEvent, identity: LocalIdentity): Uint8Array {
  return pqcProvider.sign(encoder.encode(canonicalJson(event)), identity.signatureSecretKey);
}

export function verifyEventSignature(
  event: DecryptionEvent,
  signature: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  try {
    return pqcProvider.verify(signature, encoder.encode(canonicalJson(event)), publicKey);
  } catch {
    return false;
  }
}

async function deriveWrapKey(
  sharedSecret: Uint8Array,
  salt: string,
  documentId: string,
  recipientKeyId: string,
): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', toArrayBuffer(sharedSecret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(fromBase64(salt)),
      info: toArrayBuffer(encoder.encode(`SIH-26237:content-key:${documentId}:${recipientKeyId}`)),
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export function parseDistribution(serialized: string): DistributionPackage {
  let value: unknown;
  try {
    value = JSON.parse(serialized);
  } catch {
    throw new Error('Distribution package is not valid JSON.');
  }
  if (!value || typeof value !== 'object') throw new Error('Distribution package has an invalid structure.');
  const candidate = value as Partial<DistributionPackage>;
  if (
    candidate.version !== 1 ||
    typeof candidate.documentId !== 'string' ||
    typeof candidate.fileName !== 'string' ||
    candidate.mediaType !== 'application/pdf' ||
    typeof candidate.originalDigest !== 'string' ||
    typeof candidate.ciphertext !== 'string' ||
    typeof candidate.dataNonce !== 'string' ||
    !Array.isArray(candidate.envelopes) ||
    candidate.envelopes.length === 0 ||
    candidate.envelopes.length > 100
  ) {
    throw new Error('Distribution package is malformed or uses an unsupported version.');
  }
  const pkg = candidate as DistributionPackage;
  if (
    pkg.fileName.length > 255 ||
    /[\\/\x00-\x1f]/.test(pkg.fileName) ||
    pkg.fileName === '.' ||
    pkg.fileName === '..'
  ) throw new Error('Distribution package has an invalid PDF filename.');
  if (
    pkg.algorithmProfile?.kem !== 'ML-KEM-768' ||
    pkg.algorithmProfile?.signature !== 'ML-DSA-65' ||
    pkg.algorithmProfile?.contentCipher !== 'AES-256-GCM' ||
    pkg.algorithmProfile?.keyDerivation !== 'HKDF-SHA-256'
  ) throw new Error('Distribution package uses an unsupported algorithm profile.');
  if (!/^[a-f0-9]{32}$/.test(pkg.documentId)) throw new Error('Distribution package has an invalid document ID.');
  if (!/^[a-f0-9]{24}$/.test(pkg.envelopes[0]?.recipientKeyId ?? '')) throw new Error('Distribution package has an invalid recipient key ID.');
  const seenKeys = new Set<string>();
  for (const envelope of pkg.envelopes) {
    if (
      typeof envelope.recipientKeyId !== 'string' ||
      typeof envelope.kemCiphertext !== 'string' ||
      typeof envelope.wrapSalt !== 'string' ||
      typeof envelope.wrapNonce !== 'string' ||
      typeof envelope.wrappedContentKey !== 'string'
    ) throw new Error('Distribution package contains a malformed recipient envelope.');
    if (!/^[a-f0-9]{24}$/.test(envelope.recipientKeyId) || seenKeys.has(envelope.recipientKeyId)) {
      throw new Error('Distribution package has a duplicate or invalid recipient key ID.');
    }
    seenKeys.add(envelope.recipientKeyId);
    if (
      fromBase64(envelope.kemCiphertext).length !== 1088 ||
      fromBase64(envelope.wrapSalt).length !== 16 ||
      fromBase64(envelope.wrapNonce).length !== 12 ||
      fromBase64(envelope.wrappedContentKey).length !== 48
    ) throw new Error('Distribution package contains an invalid key envelope.');
  }
  const ciphertext = fromBase64(pkg.ciphertext);
  if (ciphertext.length < 16 || ciphertext.length > MAX_FILE_BYTES + 32) throw new Error('Distribution package ciphertext has an invalid size.');
  if (fromBase64(pkg.dataNonce).length !== 12) throw new Error('Distribution package has an invalid AES-GCM nonce.');
  if (!/^[a-f0-9]{64}$/.test(pkg.originalDigest)) throw new Error('Distribution package has an invalid document digest.');
  if (!pkg.fileName.toLowerCase().endsWith('.pdf')) throw new Error('Distribution package does not contain a PDF.');
  if (fromBase64(pkg.ciphertext).length > MAX_FILE_BYTES + 32) throw new Error('Distribution package exceeds the 20 MiB document limit.');
  return pkg;
}

export function decodeSignature(value: string): Uint8Array {
  return fromBase64(value);
}

export function decodePublicKey(value: string): Uint8Array {
  return fromBase64(value);
}

export function eventBytes(event: DecryptionEvent): Uint8Array {
  return encoder.encode(canonicalJson(event));
}
