// 01 Chain 纠删码：GF(256) 系统化 Reed-Solomon。
// 数据分成 k 份，生成 m 份校验，任意 k 份可完整恢复；不依赖任何外部库或代币。
const PRIMITIVE_POLY = 0x11d;
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);

let value = 1;
for (let i = 0; i < 255; i += 1) {
  EXP[i] = value;
  LOG[value] = i;
  value <<= 1;
  if (value & 0x100) value ^= PRIMITIVE_POLY;
}
for (let i = 255; i < 512; i += 1) EXP[i] = EXP[i - 255];

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function gfInv(a) {
  if (a === 0) throw new Error('zero has no inverse');
  return EXP[255 - LOG[a]];
}

function gfPow(base, exponent) {
  let result = 1;
  let current = base;
  let power = exponent;
  while (power > 0) {
    if (power & 1) result = gfMul(result, current);
    current = gfMul(current, current);
    power >>= 1;
  }
  return result;
}

function matMul(left, right) {
  const rows = left.length;
  const inner = right.length;
  const cols = right[0].length;
  const out = Array.from({ length: rows }, () => new Uint8Array(cols));
  for (let i = 0; i < rows; i += 1) {
    for (let k = 0; k < inner; k += 1) {
      const factor = left[i][k];
      if (factor === 0) continue;
      for (let j = 0; j < cols; j += 1) {
        out[i][j] ^= gfMul(factor, right[k][j]);
      }
    }
  }
  return out;
}

function invertMatrix(matrix) {
  const n = matrix.length;
  const aug = matrix.map((row, r) => {
    const out = new Uint8Array(n * 2);
    out.set(row, 0);
    out[n + r] = 1;
    return out;
  });

  for (let col = 0; col < n; col += 1) {
    let pivot = col;
    while (pivot < n && aug[pivot][col] === 0) pivot += 1;
    if (pivot === n) throw new Error('matrix is not invertible');
    if (pivot !== col) [aug[pivot], aug[col]] = [aug[col], aug[pivot]];

    const scale = gfInv(aug[col][col]);
    for (let j = 0; j < n * 2; j += 1) aug[col][j] = gfMul(aug[col][j], scale);

    for (let r = 0; r < n; r += 1) {
      if (r === col) continue;
      const factor = aug[r][col];
      if (factor === 0) continue;
      for (let j = 0; j < n * 2; j += 1) aug[r][j] ^= gfMul(factor, aug[col][j]);
    }
  }

  return aug.map((row) => Array.from(row.slice(n)));
}

const generatorCache = new Map();

export function generatorMatrix(k, m) {
  if (!Number.isInteger(k) || !Number.isInteger(m) || k < 1 || m < 1 || k + m > 255) {
    throw new Error('invalid shard parameters');
  }
  const cacheKey = `${k}:${m}`;
  if (generatorCache.has(cacheKey)) return generatorCache.get(cacheKey);

  const n = k + m;
  const vandermonde = Array.from({ length: n }, (_, row) =>
    Array.from({ length: k }, (_, col) => gfPow(row, col)),
  );
  const topInverse = invertMatrix(vandermonde.slice(0, k));
  const generator = matMul(vandermonde, topInverse);
  generatorCache.set(cacheKey, generator);
  return generator;
}

export function encodeShards(dataShards, k, m) {
  if (dataShards.length !== k) throw new Error(`expected ${k} data shards`);
  const shardSize = dataShards[0].length;
  const generator = generatorMatrix(k, m);
  const shards = [];
  for (let i = 0; i < k; i += 1) {
    shards.push(dataShards[i]);
  }
  for (let i = k; i < k + m; i += 1) {
    const parity = new Uint8Array(shardSize);
    for (let j = 0; j < k; j += 1) {
      const factor = generator[i][j];
      if (factor === 0) continue;
      const source = dataShards[j];
      for (let p = 0; p < shardSize; p += 1) {
        parity[p] ^= gfMul(factor, source[p]);
      }
    }
    shards.push(parity);
  }
  return shards;
}

export function encode(bytes, k, m) {
  if (!Number.isInteger(k) || !Number.isInteger(m) || k < 1 || m < 1 || k + m > 255) {
    throw new Error('invalid shard parameters');
  }
  const shardSize = Math.max(1, Math.ceil(bytes.length / k));
  const padded = new Uint8Array(shardSize * k);
  padded.set(bytes);
  const dataShards = Array.from({ length: k }, (_, index) =>
    padded.subarray(index * shardSize, (index + 1) * shardSize),
  );
  return {
    shardSize,
    dataShards,
    shards: encodeShards(dataShards, k, m),
  };
}

export function decodeShards(shards, indices, k, m, shardSize, size) {
  if (!Array.isArray(shards) || shards.length < k) {
    throw new Error(`need ${k} shards, got ${shards?.length ?? 0}`);
  }
  if (indices.length !== shards.length) throw new Error('shard indices mismatch');
  const generator = generatorMatrix(k, m);
  const submatrix = indices.slice(0, k).map((index) => generator[index]);
  const inverse = invertMatrix(submatrix);
  const used = shards.slice(0, k);

  const dataShards = [];
  for (let j = 0; j < k; j += 1) {
    const out = new Uint8Array(shardSize);
    for (let r = 0; r < k; r += 1) {
      const factor = inverse[j][r];
      if (factor === 0) continue;
      const source = used[r];
      for (let p = 0; p < shardSize; p += 1) {
        out[p] ^= gfMul(factor, source[p]);
      }
    }
    dataShards.push(out);
  }

  const joined = new Uint8Array(shardSize * k);
  dataShards.forEach((shard, index) => joined.set(shard, index * shardSize));
  return joined.subarray(0, size);
}
