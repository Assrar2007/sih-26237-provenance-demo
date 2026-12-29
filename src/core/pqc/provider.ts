export type KemKeyPair = { publicKey: Uint8Array; secretKey: Uint8Array };
export type SignatureKeyPair = { publicKey: Uint8Array; secretKey: Uint8Array };

export interface PqcProvider {
  readonly name: string;
  generateKemKeyPair(): KemKeyPair;
  encapsulate(publicKey: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
  generateSignatureKeyPair(): SignatureKeyPair;
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}
