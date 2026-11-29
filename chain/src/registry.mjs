// 01 Chain 节点注册表：验证者、存储节点、归档节点、死亡证明 oracle。
// 国籍不是身份属性，而是基础设施在签名描述符里声明的司法辖区，用于分布策略与数据驻留。
import { nodeAddress, sign, verify, encode, hashHex } from './crypto.mjs';
import { eventBody, signEvent } from './events.mjs';

export const NODE_ROLES = new Set(['validator', 'storage', 'archive', 'oracle']);
export const JURISDICTION_PATTERN = /^[A-Z]{2}$/;

// 测试网下限 3 国、单国 ≤1/3；主网下限 5 国、单国 ≤1/4。
export const DISTRIBUTION_POLICIES = {
  testnet: { minCountries: 3, maxShare: 1 / 3 },
  mainnet: { minCountries: 5, maxShare: 1 / 4 },
};

function attributeShare(nodes, attribute) {
  const counts = {};
  for (const node of nodes) {
    const value = node.metadata?.[attribute] ?? 'unknown';
    counts[value] = (counts[value] ?? 0) + 1;
  }
  let top = null;
  for (const [name, count] of Object.entries(counts)) {
    if (!top || count > top.count) top = { name, count };
  }
  return {
    counts,
    top: top?.name ?? null,
    share: nodes.length === 0 ? 0 : (top?.count ?? 0) / nodes.length,
  };
}

export function createNodeDescriptor({ identity, roles, endpoint, jurisdiction, metadata = {} }) {
  if (!identity || typeof identity.publicKey !== 'string' || typeof identity.secretKey !== 'string') {
    throw new Error('node identity with publicKey and secretKey required');
  }
  if (!Array.isArray(roles) || roles.length === 0) throw new Error('roles required');
  const uniqueRoles = [...new Set(roles)].sort();
  for (const role of uniqueRoles) {
    if (!NODE_ROLES.has(role)) throw new Error(`invalid role: ${role}`);
  }
  if (!JURISDICTION_PATTERN.test(jurisdiction ?? '')) {
    throw new Error('jurisdiction must be ISO 3166-1 alpha-2, e.g. SG');
  }
  if (typeof endpoint !== 'string' || endpoint.length === 0) throw new Error('endpoint required');

  const alg = identity.alg ?? 1;
  const body = {
    domain: '01:node-descriptor:v1',
    node_id: identity.nodeId ?? nodeAddress({ alg, publicKey: identity.publicKey }),
    alg,
    public_key: identity.publicKey,
    roles: uniqueRoles,
    endpoint,
    jurisdiction,
    metadata,
  };
  return { ...body, signature: sign(alg, encode(body), identity.secretKey) };
}

export function verifyNodeDescriptor(descriptor) {
  if (!descriptor || descriptor.domain !== '01:node-descriptor:v1') return false;
  const { signature, ...body } = descriptor;
  if (!signature || !Array.isArray(body.roles) || body.roles.length === 0) return false;
  if (!JURISDICTION_PATTERN.test(body.jurisdiction ?? '')) return false;
  if (!body.roles.every((role) => NODE_ROLES.has(role))) return false;
  return verify(body.alg, signature, encode(body), body.public_key);
}

// 节点注册/吊销事件由创世验证者按 2/3+ 门限共同批准后写入链上状态。
export function nodeRegisterHash(descriptor) {
  return hashHex(descriptor);
}

export function nodeRevokeHash(nodeId, reason) {
  return hashHex({ domain: '01:node-revoke:v1', node_id: nodeId, reason });
}

export function nodeApprovalDigest(chainId, action, nodeId, payloadHash) {
  return encode({
    domain: '01:node-approval:v1',
    chain_id: chainId,
    action,
    node_id: nodeId,
    payload_hash: payloadHash,
  });
}

export function makeNodeApproval(chainId, action, nodeId, payloadHash, validator) {
  return {
    validator: validator.address,
    signature: sign(
      validator.alg,
      nodeApprovalDigest(chainId, action, nodeId, payloadHash),
      validator.secretKey,
    ),
  };
}

export function registerNodeEvent({ chainId, descriptor, registrar, approvals, timestamp }) {
  const body = eventBody({
    type: 'node.register',
    identity: descriptor.node_id,
    actor: registrar.address,
    seq: 0,
    timestamp,
    payload: { descriptor, approvals },
  });
  return signEvent(chainId, body, registrar.secretKey, registrar.alg);
}

export function revokeNodeEvent({
  chainId,
  nodeId,
  reason = '',
  registrar,
  approvals,
  timestamp,
}) {
  const body = eventBody({
    type: 'node.revoke',
    identity: nodeId,
    actor: registrar.address,
    seq: 0,
    timestamp,
    payload: { node_id: nodeId, reason, approvals },
  });
  return signEvent(chainId, body, registrar.secretKey, registrar.alg);
}

export class NodeRegistry {
  constructor() {
    this.nodes = new Map();
  }

  add(descriptor) {
    if (!verifyNodeDescriptor(descriptor)) throw new Error('invalid node descriptor');
    if (this.nodes.has(descriptor.node_id)) throw new Error(`node already registered: ${descriptor.node_id}`);
    this.nodes.set(descriptor.node_id, {
      ...descriptor,
      status: 'active',
      registered_at: new Date().toISOString(),
    });
    return this.nodes.get(descriptor.node_id);
  }

  revoke(nodeId, reason = 'manual') {
    const node = this.nodes.get(nodeId);
    if (!node) throw new Error(`unknown node: ${nodeId}`);
    node.status = 'revoked';
    node.revoked_at = new Date().toISOString();
    node.revoke_reason = reason;
    return node;
  }

  get(nodeId) {
    return this.nodes.get(nodeId) ?? null;
  }

  active(role = null) {
    return [...this.nodes.values()].filter(
      (node) => node.status === 'active' && (!role || node.roles.includes(role)),
    );
  }

  distribution(role = null) {
    const nodes = this.active(role);
    const counts = {};
    for (const node of nodes) counts[node.jurisdiction] = (counts[node.jurisdiction] ?? 0) + 1;
    const total = nodes.length;
    const maxShare = total === 0 ? 0 : Math.max(...Object.values(counts)) / total;
    return {
      role,
      total,
      countries: Object.keys(counts).sort(),
      counts,
      maxShare,
    };
  }

  checkDistribution(role, { minCountries = 3, maxShare = 1 / 3 } = {}) {
    const distribution = this.distribution(role);
    if (distribution.total === 0) return { ok: false, reason: `no active ${role} nodes`, ...distribution };
    if (distribution.countries.length < minCountries) {
      return {
        ok: false,
        reason: `need at least ${minCountries} countries, got ${distribution.countries.length}`,
        ...distribution,
      };
    }
    if (distribution.maxShare > maxShare) {
      return {
        ok: false,
        reason: `single country share ${(distribution.maxShare * 100).toFixed(1)}% exceeds ${(maxShare * 100).toFixed(1)}%`,
        ...distribution,
      };
    }
    return { ok: true, reason: null, ...distribution };
  }

  // 云厂商 / ASN 集中度由调用方给出上限，避免同一供应商或同一网络造成伪分散。
  checkInfrastructure(role, { maxProviderShare = null, maxAsnShare = null } = {}) {
    const nodes = this.active(role);
    if (nodes.length === 0) return { ok: false, reason: `no active ${role} nodes`, total: 0 };
    for (const [label, attribute, limit] of [
      ['provider', 'provider', maxProviderShare],
      ['ASN', 'asn', maxAsnShare],
    ]) {
      if (limit === null) continue;
      const result = attributeShare(nodes, attribute);
      if (result.share > limit) {
        return {
          ok: false,
          reason: `${label} ${result.top} share ${(result.share * 100).toFixed(1)}% exceeds ${(limit * 100).toFixed(1)}%`,
          total: nodes.length,
          counts: result.counts,
        };
      }
    }
    return { ok: true, reason: null, total: nodes.length };
  }
}
