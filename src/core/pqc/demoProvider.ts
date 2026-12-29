import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import type { PqcProvider } from './provider';

export const pqcProvider: PqcProvider = {
  name: '@noble/post-quantum 0.8.1 (demo only)',
  generateKemKeyPair: () => ml_kem768.keygen(),
  encapsulate: (publicKey) => ml_kem768.encapsulate(publicKey),
  decapsulate: (cipherText, secretKey) => ml_kem768.decapsulate(cipherText, secretKey),
  generateSignatureKeyPair: () => ml_dsa65.keygen(),
  sign: (message, secretKey) => ml_dsa65.sign(message, secretKey),
  verify: (signature, message, publicKey) => ml_dsa65.verify(signature, message, publicKey),
};
