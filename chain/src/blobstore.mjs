// Encrypted content-addressed blob store. Nodes only ever see ciphertext.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { random, encrypt, decrypt, kemWrap, kemUnwrap, hashBytes, hex, unhex } from './crypto.mjs';

export class BlobStore {
  constructor(dir) {
    this.dir = dir;
    mkdirSync(dir, { recursive: true });
  }

  put(plaintext, ownerKemPublicKey) {
    const contentKey = random(32);
    const box = encrypt(contentKey, plaintext);
    const ciphertext = unhex(box.ciphertext);
    const contentHash = hex(hashBytes(ciphertext));
    writeFileSync(join(this.dir, `${contentHash}.bin`), ciphertext, { mode: 0o600 });
    return {
      content_hash: contentHash,
      size: ciphertext.length,
      cipher: box.cipher,
      nonce: box.nonce,
      key_wrap: kemWrap(ownerKemPublicKey, contentKey),
    };
  }

  get(manifest, ownerKemSecretKey) {
    const contentKey = kemUnwrap(ownerKemSecretKey, manifest.key_wrap);
    const ciphertext = readFileSync(join(this.dir, `${manifest.content_hash}.bin`));
    return decrypt(contentKey, { nonce: manifest.nonce, ciphertext: hex(ciphertext) });
  }
}
