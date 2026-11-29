// 01 Chain 分区锚定用的 Merkle 树。
import { hashBytes, hex } from './crypto.mjs';

function pair(left, right) {
  const a = Buffer.from(left, 'hex');
  const b = Buffer.from(right, 'hex');
  return hex(hashBytes(Buffer.concat([a, b])));
}

export function merkleRoot(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) throw new Error('leaves required');
  let level = leaves.map((leaf) => String(leaf).toLowerCase());
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(pair(level[i], level[i + 1] ?? level[i]));
    }
    level = next;
  }
  return level[0];
}

export function merkleProof(leaves, target) {
  const index = leaves.indexOf(target);
  if (index < 0) return null;
  let level = leaves.map((leaf) => String(leaf).toLowerCase());
  let cursor = index;
  const path = [];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(pair(left, right));
      if (i === cursor || i + 1 === cursor) {
        path.push({ side: cursor === i ? 'right' : 'left', hash: cursor === i ? right : left });
        cursor = Math.floor(i / 2);
      }
    }
    level = next;
  }
  return { root: level[0], path };
}

export function verifyMerkleProof(leaf, path, root) {
  let current = String(leaf).toLowerCase();
  for (const step of path) {
    current = step.side === 'right' ? pair(current, step.hash) : pair(step.hash, current);
  }
  return current === String(root).toLowerCase();
}
