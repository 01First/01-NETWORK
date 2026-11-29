// 01 Chain reference crypto: PQC signatures, KEM, hashing, canonical encoding.
// No self-invented cryptography. All primitives are NIST standards via audited libraries.
import { randomBytes } from 'node:crypto';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { bech32m } from '@scure/base';
import * as dagCbor from '@ipld/dag-cbor';

export const ALGS = {
  1: { name: 'ML-DSA-65', impl: ml_dsa65 },
  2: { name: 'SLH-DSA-SHA2-128s', impl: slh_dsa_sha2_128s },
  3: { name: 'ML-DSA-87', impl: ml_dsa87 },
};

export const hex = (u8) => Buffer.from(u8).toString('hex');
export const unhex = (s) => Uint8Array.from(Buffer.from(String(s).replace(/^0x/, ''), 'hex'));
export const encode = (obj) => dagCbor.encode(obj);
export const decode = (bytes) => dagCbor.decode(bytes);
export const hashBytes = (bytes) => sha3_256(bytes);
export const hash = (obj) => sha3_256(encode(obj));
export const hashHex = (obj) => hex(hash(obj));
export const random = (n) => Uint8Array.from(randomBytes(n));

export function algName(id) {
  const a = ALGS[id];
  if (!a) throw new Error(`unsupported algorithm id: ${id}`);
  return a.name;
}

export function keygen(alg = 1) {
  const a = ALGS[alg];
  if (!a) throw new Error(`unsupported algorithm id: ${alg}`);
  const kp = a.impl.keygen();
  return { alg, publicKey: hex(kp.publicKey), secretKey: hex(kp.secretKey) };
}

export function sign(alg, msg, secretKey) {
  const a = ALGS[alg];
  if (!a) throw new Error(`unsupported algorithm id: ${alg}`);
  return hex(a.impl.sign(msg, unhex(secretKey)));
}

export function verify(alg, signature, msg, publicKey) {
  const a = ALGS[alg];
  if (!a) throw new Error(`unsupported algorithm id: ${alg}`);
  return a.impl.verify(unhex(signature), msg, unhex(publicKey));
}

export function identityId({ alg, publicKey, salt }) {
  const digest = hash({ domain: '01:id:v1', alg, publicKey, salt });
  return bech32m.encode('01id', bech32m.toWords(digest));
}

export function validatorAddress({ alg, publicKey }) {
  const digest = hash({ domain: '01:validator:v1', alg, publicKey });
  return bech32m.encode('01val', bech32m.toWords(digest));
}

export function storageNodeAddress({ alg, publicKey }) {
  const digest = hash({ domain: '01:storage-node:v1', alg, publicKey });
  return bech32m.encode('01sto', bech32m.toWords(digest));
}

export function nodeAddress({ alg, publicKey }) {
  const digest = hash({ domain: '01:node:v1', alg, publicKey });
  return bech32m.encode('01node', bech32m.toWords(digest));
}

export function kemKeygen() {
  const kp = ml_kem768.keygen();
  return { publicKey: hex(kp.publicKey), secretKey: hex(kp.secretKey) };
}

export function kemWrap(publicKey, secret) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(unhex(publicKey));
  const nonce = random(24);
  const ciphertext = xchacha20poly1305(sharedSecret, nonce).encrypt(secret);
  return { kem_ciphertext: hex(cipherText), nonce: hex(nonce), ciphertext: hex(ciphertext) };
}

export function kemUnwrap(secretKey, wrapped) {
  const shared = ml_kem768.decapsulate(unhex(wrapped.kem_ciphertext), unhex(secretKey));
  return xchacha20poly1305(shared, unhex(wrapped.nonce)).decrypt(unhex(wrapped.ciphertext));
}

export function encrypt(key, plaintext) {
  const nonce = random(24);
  return {
    cipher: 'xchacha20poly1305',
    nonce: hex(nonce),
    ciphertext: hex(xchacha20poly1305(key, nonce).encrypt(plaintext)),
  };
}

export function decrypt(key, box) {
  return xchacha20poly1305(key, unhex(box.nonce)).decrypt(unhex(box.ciphertext));
}
