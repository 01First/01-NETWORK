// Shamir secret sharing over GF(256), used for inheritance key shares.
// Reference implementation only; production must be audited.
import { random } from './crypto.mjs';

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(function init() {
  // Generator 3 is primitive for the AES polynomial 0x11b.
  let x = 1;
  const xtime = (v) => ((v << 1) ^ ((v & 0x80) ? 0x11b : 0)) & 0xff;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x ^= xtime(x);
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();

function mul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function div(a, b) {
  if (b === 0) throw new Error('division by zero');
  if (a === 0) return 0;
  return EXP[(LOG[a] - LOG[b] + 255) % 255];
}

function evalPoly(coeffs, x) {
  let y = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) y = mul(y, x) ^ coeffs[i];
  return y;
}

export function split(secret, n, k) {
  if (!(secret instanceof Uint8Array)) secret = Uint8Array.from(secret);
  if (k < 1 || k > n || n > 255) throw new Error('invalid threshold');
  const shares = Array.from({ length: n }, (_, i) => ({ x: i + 1, y: new Uint8Array(secret.length) }));
  for (let b = 0; b < secret.length; b++) {
    const coeffs = new Uint8Array(k);
    coeffs[0] = secret[b];
    for (let i = 1; i < k; i++) coeffs[i] = random(1)[0];
    for (const s of shares) s.y[b] = evalPoly(coeffs, s.x);
  }
  return shares;
}

export function combine(shares) {
  if (!shares.length) throw new Error('no shares');
  const len = shares[0].y.length;
  const out = new Uint8Array(len);
  for (let b = 0; b < len; b++) {
    let acc = 0;
    for (let i = 0; i < shares.length; i++) {
      const xi = shares[i].x;
      let num = 1;
      let den = 1;
      for (let j = 0; j < shares.length; j++) {
        if (i === j) continue;
        const xj = shares[j].x;
        num = mul(num, xj);
        den = mul(den, xi ^ xj);
      }
      acc ^= mul(shares[i].y[b], div(num, den));
    }
    out[b] = acc;
  }
  return out;
}
