// 01 Chain 可检索性证明（PoR）：密文分块 Merkle 树 + 随机抽检。
// 存储节点必须返回指定块及其 Merkle 路径，校验者只需持有根哈希即可验证。
import { randomBytes } from 'node:crypto';
import { hashBytes, hex, unhex } from './crypto.mjs';

export const DEFAULT_CHUNK_SIZE = 4096;

const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);

function concat(parts) {
  return new Uint8Array(Buffer.concat(parts.map((part) => Buffer.from(part))));
}

function leafHash(chunk) {
  return hashBytes(concat([LEAF_PREFIX, chunk]));
}

function branchHash(left, right) {
  return hashBytes(concat([NODE_PREFIX, left, right]));
}

export function chunkBytes(bytes, chunkSize = DEFAULT_CHUNK_SIZE) {
  if (!Number.isInteger(chunkSize) || chunkSize < 1) throw new Error('invalid chunk size');
  const chunks = [];
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    chunks.push(bytes.subarray(offset, offset + chunkSize));
  }
  if (chunks.length === 0) chunks.push(new Uint8Array(0));
  return chunks;
}

export function buildMerkleTree(bytes, chunkSize = DEFAULT_CHUNK_SIZE) {
  const chunks = chunkBytes(bytes, chunkSize);
  const levels = [chunks.map(leafHash)];
  let level = levels[0];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(branchHash(left, right));
    }
    levels.push(next);
    level = next;
  }
  return {
    root: hex(level[0]),
    chunkCount: chunks.length,
    chunks,
    levels,
  };
}

export function merkleProof(tree, index) {
  if (!Number.isInteger(index) || index < 0 || index >= tree.chunkCount) {
    throw new Error(`invalid chunk index: ${index}`);
  }
  const path = [];
  let cursor = index;
  for (let depth = 0; depth < tree.levels.length - 1; depth += 1) {
    const level = tree.levels[depth];
    const isLeft = cursor % 2 === 0;
    const siblingIndex = isLeft ? cursor + 1 : cursor - 1;
    const sibling = siblingIndex < level.length ? level[siblingIndex] : level[cursor];
    path.push({ position: isLeft ? 'right' : 'left', hash: hex(sibling) });
    cursor = Math.floor(cursor / 2);
  }
  return path;
}

export function verifyChunkProof({ chunk, index, path, root, chunkCount }) {
  try {
    if (!Number.isInteger(index) || index < 0) return false;
    if (Number.isInteger(chunkCount) && index >= chunkCount) return false;
    if (!Array.isArray(path)) return false;
    let node = leafHash(chunk);
    for (const step of path) {
      if (step.position !== 'left' && step.position !== 'right') return false;
      const sibling = unhex(step.hash);
      node = step.position === 'right' ? branchHash(node, sibling) : branchHash(sibling, node);
    }
    return hex(node) === root;
  } catch {
    return false;
  }
}

export function verifyChunkResponses(proofs, root, chunkCount) {
  if (!Array.isArray(proofs) || proofs.length === 0) return false;
  const seen = new Set();
  for (const proof of proofs) {
    if (seen.has(proof.index)) return false;
    seen.add(proof.index);
    const ok = verifyChunkProof({
      chunk: unhex(proof.chunk),
      index: proof.index,
      path: proof.path,
      root,
      chunkCount,
    });
    if (!ok) return false;
  }
  return true;
}

// 抽检下标由本地密码学随机数生成，存储节点无法预测。
export function challengeIndices(chunkCount, sample) {
  if (!Number.isInteger(chunkCount) || chunkCount < 1) throw new Error('invalid chunk count');
  const count = Math.max(1, Math.min(Number.isInteger(sample) ? sample : 3, chunkCount));
  const picked = new Set();
  while (picked.size < count) {
    picked.add(randomBytes(4).readUInt32BE(0) % chunkCount);
  }
  return [...picked].sort((a, b) => a - b);
}

// 存储节点侧：对自身保存的密文生成指定下标的块与路径。
export function proveChunks(bytes, chunkSize, indices) {
  const tree = buildMerkleTree(bytes, chunkSize);
  return {
    merkle_root: tree.root,
    chunk_count: tree.chunkCount,
    proofs: indices.map((index) => ({
      index,
      chunk: hex(tree.chunks[index]),
      path: merkleProof(tree, index),
    })),
  };
}
