// Deterministic state machine for 01 Chain v1.0.
// Genesis constitution is fixed; no admin keys, no upgrade authority.
import { hashHex, identityId, verify } from './crypto.mjs';
import { approvalDigest, verifyEvent, eventId } from './events.mjs';
import { EVENT_SCHEMAS, validateEventPayload } from './schemas.mjs';
import { merkleRoot } from './merkle.mjs';
import { quorumSize } from './consensus.mjs';
import {
  verifyNodeDescriptor,
  nodeApprovalDigest,
  nodeRegisterHash,
  nodeRevokeHash,
} from './registry.mjs';

function fail(msg) {
  throw new Error(msg);
}

// 机构 ID 由应用层生成（org_ + 16 位十六进制）；链上只校验结构，不校验成员关系。
const ORG_RE = /^org_[0-9a-f]{16}$/;
const HASH_RE = /^[0-9a-f]{64}$/;
// 身后纪念服务档位：链上只记录所选档位与公开范围，价格由应用目录展示。
const MEMORIAL_PLANS = new Set(['standard', 'private', 'hall']);

export class ChainState {
  constructor(genesis) {
    this.genesis = genesis;
    this.chainId = genesis.chain_id;
    this.height = 0;
    this.lastHash = genesis.hash;
    // 区块时间只需在链上单调递增；创世 created_at 是文档时间，不参与区块排序。
    this.lastTimestamp = 0;
    this.identities = new Map();
    this.events = new Map();
    this.blobs = new Map();
    this.recordOwners = new Map();
    this.publications = new Map();
    this.namespaces = new Map();
    this.documents = new Map();
    this.anchors = new Map();
    this.anchorIndex = new Map();
    this.streamAnchors = new Map();
    this.social = new Map();
    this.groups = new Map();
    this.follows = new Map();
    this.nodes = new Map();
  }

  clone() {
    const s = new ChainState(this.genesis);
    s.height = this.height;
    s.lastHash = this.lastHash;
    s.lastTimestamp = this.lastTimestamp;
    for (const [k, v] of this.identities) s.identities.set(k, structuredClone(v));
    for (const [k, v] of this.events) s.events.set(k, structuredClone(v));
    for (const [k, v] of this.blobs) s.blobs.set(k, structuredClone(v));
    for (const [k, v] of this.recordOwners) s.recordOwners.set(k, structuredClone(v));
    for (const [k, v] of this.publications) s.publications.set(k, structuredClone(v));
    for (const [k, v] of this.namespaces) s.namespaces.set(k, structuredClone(v));
    for (const [k, v] of this.documents) s.documents.set(k, structuredClone(v));
    for (const [k, v] of this.anchors) s.anchors.set(k, structuredClone(v));
    for (const [k, v] of this.anchorIndex) s.anchorIndex.set(k, structuredClone(v));
    for (const [k, v] of this.streamAnchors) s.streamAnchors.set(k, structuredClone(v));
    for (const [k, v] of this.social) s.social.set(k, structuredClone(v));
    for (const [k, v] of this.groups) s.groups.set(k, structuredClone(v));
    for (const [k, v] of this.follows) s.follows.set(k, structuredClone(v));
    for (const [k, v] of this.nodes) s.nodes.set(k, structuredClone(v));
    return s;
  }

  identity(id) {
    const it = this.identities.get(id);
    if (!it) fail(`identity not found: ${id}`);
    return it;
  }

  applyEvent(event, height, blockTime) {
    if (!event || typeof event !== 'object') fail('invalid event');
    // 区块应用时同样执行模板校验：只校验、不改写，保证所有节点结果一致。
    validateEventPayload(event.type, event.payload);
    if (event.type === 'identity.register') return this._register(event, height, blockTime);
    if (event.type === 'node.register') return this._registerNode(event, height, blockTime);
    if (event.type === 'node.revoke') return this._revokeNode(event, height, blockTime);
    const target = this.identity(event.identity);
    if (target.status === 'memorial') fail('identity is in memorial state');

    if (event.type === 'inheritance.claim') {
      return this._claim(event, target, height, blockTime);
    }
    if (event.type === 'memorial.enter') {
      return this._memorial(event, target, height, blockTime);
    }

    if (event.actor !== event.identity) fail('owner event signer mismatch');
    if (event.seq !== target.lastSeq + 1) fail(`bad sequence: expected ${target.lastSeq + 1}, got ${event.seq}`);
    if (!verifyEvent(this.chainId, event, target.alg, target.publicKey)) fail('bad event signature');

    switch (event.type) {
      case 'event.record': {
        if (target.status !== 'active') fail('identity is not active');
        const h = event.payload?.content_hash;
        if (typeof h !== 'string' || !HASH_RE.test(h)) fail('content_hash must be a 64-char hash');
        this.blobs.set(h, { content_hash: h, manifest: event.payload.manifest ?? null });
        if (!this.recordOwners.has(h)) this.recordOwners.set(h, new Set());
        this.recordOwners.get(h).add(event.identity);
        target.lastActivity = blockTime;
        break;
      }
      case 'record.publish': {
        if (target.status !== 'active') fail('identity is not active');
        const h = event.payload?.content_hash;
        if (typeof h !== 'string' || !HASH_RE.test(h)) fail('content_hash must be a 64-char hash');
        const owners = this.recordOwners.get(h);
        if (!owners || !owners.has(event.identity)) fail('record does not belong to signer');
        const visibility = event.payload?.visibility;
        if (visibility !== 'public' && visibility !== 'unlisted') fail('invalid visibility');
        const existing = this.publications.get(h);
        const kind = typeof event.payload?.kind === 'string' ? event.payload.kind.slice(0, 32) : 'record';
        const title = typeof event.payload?.title === 'string' ? event.payload.title.slice(0, 120) : '';
        this.publications.set(h, {
          content_hash: h,
          identity: event.identity,
          visibility,
          kind: existing?.kind ?? kind,
          title: title || existing?.title || '',
          published_at: existing?.published_at ?? blockTime,
          published_height: existing?.published_height ?? height,
          updated_at: blockTime,
          version: (existing?.version ?? 0) + 1,
        });
        target.lastActivity = blockTime;
        break;
      }
      case 'record.visibility': {
        if (target.status !== 'active') fail('identity is not active');
        const h = event.payload?.content_hash;
        const existing = typeof h === 'string' ? this.publications.get(h) : null;
        if (!existing) fail('record is not published');
        if (existing.identity !== event.identity) fail('record does not belong to signer');
        const visibility = event.payload?.visibility;
        if (visibility !== 'public' && visibility !== 'unlisted' && visibility !== 'private') {
          fail('invalid visibility');
        }
        this.publications.set(h, {
          ...existing,
          visibility,
          updated_at: blockTime,
          version: existing.version + 1,
        });
        target.lastActivity = blockTime;
        break;
      }
      case 'namespace.create': {
        if (target.status !== 'active') fail('identity is not active');
        const kind = event.payload?.kind;
        const name = event.payload?.name;
        if (!kind || !name) fail('namespace kind and name are required');
        const id = hashHex({ domain: '01:namespace:v1', owner: event.identity, kind, name });
        if (this.namespaces.has(id)) fail('namespace already exists');
        this.namespaces.set(id, {
          id,
          owner: event.identity,
          kind,
          name,
          created_at: blockTime,
          height,
        });
        target.lastActivity = blockTime;
        break;
      }
      case 'will.publish':
      case 'announcement.publish':
      case 'work.publish':
      case 'ip.claim':
      case 'contract.sign': {
        if (target.status !== 'active') fail('identity is not active');
        const schema = EVENT_SCHEMAS[event.type];
        if (!schema) fail(`missing schema for ${event.type}`);
        let namespace = event.payload?.namespace;
        if (!namespace) {
          if (schema.namespace === 'organization' || schema.namespace === 'creator' || schema.namespace === 'project') {
            fail('namespace is required for this event type');
          }
          namespace = event.identity;
        } else {
          const space = this.namespaces.get(namespace);
          if (!space) fail('unknown namespace');
          if (space.owner !== event.identity) fail('namespace is not owned by signer');
          if (schema.namespace !== 'any' && space.kind !== schema.namespace) {
            fail(`namespace must be ${schema.namespace}`);
          }
        }
        const h = event.payload?.content_hash ?? event.payload?.contract_hash;
        if (!h) fail('content hash required');
        const existing = this.documents.get(h);
        if (existing) {
          if (existing.type !== event.type) fail('document hash already anchored by another type');
          if (event.type !== 'contract.sign') {
            if (existing.namespace !== namespace) fail('document namespace mismatch');
            fail('document already anchored');
          }
          if (!existing.payload.parties.includes(event.identity)) fail('signer is not a contract party');
          const signingOrg = event.payload?.org_id;
          if (signingOrg && !ORG_RE.test(signingOrg)) fail('invalid org_id');
          if (existing.payload.category === 'p2p' && signingOrg) {
            fail('personal contract cannot bind an organization');
          }
          if (!existing.signers.includes(event.identity)) {
            existing.signers.push(event.identity);
            if (signingOrg) {
              existing.org_bindings ??= {};
              existing.org_bindings[event.identity] = signingOrg;
            }
          }
          existing.updated_at = blockTime;
        } else {
          if (event.type === 'contract.sign') {
            const parties = Array.isArray(event.payload?.parties) ? event.payload.parties : [];
            if (parties.length < 2) fail('contract requires at least two parties');
            if (new Set(parties).size !== parties.length) fail('contract parties must be unique');
            if (!parties.includes(event.identity)) fail('signer must be a contract party');
            const milestones = event.payload?.milestones ?? 1;
            if (!Number.isInteger(milestones) || milestones < 1 || milestones > 24) {
              fail('milestones must be between 1 and 24');
            }
            const orgId = event.payload?.org_id;
            if (orgId && !ORG_RE.test(orgId)) fail('invalid org_id');
            if (event.payload?.category === 'p2p' && orgId) {
              fail('personal contract cannot bind an organization');
            }
            const amendsHash = event.payload?.amends_hash;
            if (amendsHash) {
              const original = this.documents.get(amendsHash);
              if (!original || original.type !== 'contract.sign') fail('amended contract not found');
              if (!original.payload?.parties?.includes(event.identity)) {
                fail('only an original contract party can amend it');
              }
            }
          }
          this.documents.set(h, {
            content_hash: h,
            type: event.type,
            identity: event.identity,
            namespace,
            title: event.payload?.title ?? '',
            payload: event.payload,
            visibility: event.payload?.visibility === 'public' ? 'public' : 'private',
            created_at: blockTime,
            updated_at: blockTime,
            height,
            signers: [event.identity],
            org_bindings: event.payload?.org_id ? { [event.identity]: event.payload.org_id } : {},
            progress: event.type === 'contract.sign' ? [] : undefined,
          });
        }
        target.lastActivity = blockTime;
        break;
      }
      case 'contract.fulfill': {
        if (target.status !== 'active') fail('identity is not active');
        const contract = this.documents.get(event.payload?.contract_hash);
        if (!contract || contract.type !== 'contract.sign') fail('contract not found');
        if (!contract.payload.parties.includes(event.identity)) fail('not a contract party');
        if (!contract.signers.includes(event.identity)) fail('contract must be signed first');
        const total = contract.payload.milestones ?? 1;
        const milestone = event.payload?.milestone;
        if (!Number.isInteger(milestone) || milestone < 1 || milestone > total) {
          fail('milestone is out of range');
        }
        contract.progress ??= [];
        if (contract.progress.some((item) => item.milestone === milestone && item.status !== 'rejected')) {
          fail('milestone already delivered');
        }
        const evidenceHash = event.payload?.evidence_hash;
        if (evidenceHash) {
          const owners = this.recordOwners.get(evidenceHash);
          if (!owners || !owners.has(event.identity)) fail('evidence record does not belong to signer');
        }
        contract.progress.push({
          milestone,
          status: 'delivered',
          by: event.identity,
          evidence_hash: event.payload?.evidence_hash ?? null,
          note: event.payload?.note ?? '',
          at: blockTime,
          height,
        });
        contract.updated_at = blockTime;
        target.lastActivity = blockTime;
        break;
      }
      case 'contract.accept': {
        if (target.status !== 'active') fail('identity is not active');
        const contract = this.documents.get(event.payload?.contract_hash);
        if (!contract || contract.type !== 'contract.sign') fail('contract not found');
        if (!contract.payload.parties.includes(event.identity)) fail('not a contract party');
        if (!contract.signers.includes(event.identity)) fail('contract must be signed first');
        const milestone = event.payload?.milestone;
        const delivery = [...(contract.progress ?? [])]
          .reverse()
          .find((item) => item.milestone === milestone && item.status === 'delivered');
        if (!delivery) fail('no delivered milestone to review');
        if (delivery.by === event.identity) fail('cannot accept own delivery');
        delivery.status = event.payload?.accepted === true ? 'accepted' : 'rejected';
        delivery.reviewed_by = event.identity;
        delivery.reviewed_at = blockTime;
        delivery.review_note = event.payload?.note ?? '';
        contract.updated_at = blockTime;
        target.lastActivity = blockTime;
        break;
      }
      case 'social.friend': {
        if (target.status !== 'active') fail('identity is not active');
        const peer = this.identities.get(event.payload?.peer);
        if (!peer) fail('peer identity not found');
        if (peer.id === event.identity) fail('cannot befriend self');
        if (peer.status === 'memorial') fail('peer is memorial');
        const key = `${event.identity}:${peer.id}`;
        const current = this.social.get(key) ?? { owner: event.identity, peer: peer.id, friend: false, blocked: false };
        current.friend = true;
        current.updated_at = blockTime;
        current.height = height;
        this.social.set(key, current);
        target.lastActivity = blockTime;
        break;
      }
      case 'social.block': {
        if (target.status !== 'active') fail('identity is not active');
        const peer = this.identities.get(event.payload?.peer);
        if (!peer) fail('peer identity not found');
        if (peer.id === event.identity) fail('cannot block self');
        const key = `${event.identity}:${peer.id}`;
        const current = this.social.get(key) ?? { owner: event.identity, peer: peer.id, friend: false, blocked: false };
        current.blocked = event.payload.blocked === true;
        if (current.blocked) current.friend = false;
        current.updated_at = blockTime;
        current.height = height;
        this.social.set(key, current);
        target.lastActivity = blockTime;
        break;
      }
      case 'social.group': {
        if (target.status !== 'active') fail('identity is not active');
        const groupId = event.payload?.group_id;
        if (this.groups.has(groupId)) fail('group already exists');
        this.groups.set(groupId, {
          id: groupId,
          name: event.payload.name,
          kind: event.payload.kind,
          owner: event.identity,
          created_at: blockTime,
          height,
        });
        target.lastActivity = blockTime;
        break;
      }
      case 'social.follow': {
        if (target.status !== 'active') fail('identity is not active');
        const peer = this.identities.get(event.payload?.peer);
        if (!peer) fail('peer identity not found');
        if (peer.id === event.identity) fail('cannot follow self');
        this.follows.set(`${event.identity}:${peer.id}`, {
          follower: event.identity,
          target: peer.id,
          following: event.payload.following === true,
          updated_at: blockTime,
          height,
        });
        target.lastActivity = blockTime;
        break;
      }
      case 'namespace.anchor': {
        if (target.status !== 'active') fail('identity is not active');
        const namespace = event.payload?.namespace || event.identity;
        if (namespace !== event.identity) {
          const space = this.namespaces.get(namespace);
          if (!space) fail('unknown namespace');
          if (space.owner !== event.identity) fail('namespace is not owned by signer');
        }
        const leaves = event.payload?.leaves;
        if (!Array.isArray(leaves) || leaves.length === 0) fail('leaves required');
        if (event.payload.count !== leaves.length) fail('count does not match leaves');
        if (new Set(leaves).size !== leaves.length) fail('duplicate leaves');
        if (merkleRoot(leaves) !== event.payload.root) fail('merkle root mismatch');
        if (event.payload.from_height > event.payload.to_height) fail('invalid anchor range');
        for (const leaf of leaves) {
          const doc = this.documents.get(leaf);
          if (!doc) fail(`leaf ${leaf.slice(0, 12)} is not anchored in state`);
          if (doc.namespace !== namespace) fail('leaf belongs to another namespace');
        }
        const id = `${namespace}:${event.payload.root}`;
        if (this.anchorIndex.has(id)) fail('anchor already exists');
        const anchor = {
          id,
          namespace,
          root: event.payload.root,
          leaves: [...leaves],
          from_height: event.payload.from_height,
          to_height: event.payload.to_height,
          count: leaves.length,
          identity: event.identity,
          created_at: blockTime,
          height,
        };
        this.anchorIndex.set(id, anchor);
        const list = this.anchors.get(namespace) ?? [];
        list.push(anchor);
        this.anchors.set(namespace, list);
        target.lastActivity = blockTime;
        break;
      }
      case 'stream.anchor': {
        if (target.status !== 'active') fail('identity is not active');
        const p = event.payload ?? {};
        if (typeof p.batch_id !== 'string' || p.batch_id.length === 0) fail('batch_id required');
        if (!/^[0-9a-f]{64}$/.test(p.root)) fail('invalid stream root');
        if (!Number.isInteger(p.count) || p.count < 1 || p.count > 1_000_000_000_000_000) fail('invalid stream count');
        if (!Number.isInteger(p.from_seq) || !Number.isInteger(p.to_seq) || p.from_seq > p.to_seq) {
          fail('invalid stream range');
        }
        const id = `${event.identity}:${p.batch_id}`;
        if (this.streamAnchors.has(id)) fail('stream anchor already exists');
        this.streamAnchors.set(id, {
          id,
          batch_id: p.batch_id,
          root: p.root,
          count: p.count,
          from_seq: p.from_seq,
          to_seq: p.to_seq,
          tenant_count: Number.isInteger(p.tenant_count) ? p.tenant_count : 1,
          identity: event.identity,
          height,
          created_at: blockTime,
        });
        target.lastActivity = blockTime;
        break;
      }
      case 'heartbeat': {
        if (target.status === 'claim_pending') {
          target.status = 'active';
          target.claim = null;
        }
        if (target.status !== 'active') fail('identity is not active');
        target.lastActivity = blockTime;
        break;
      }
      case 'inheritance.configure': {
        if (target.status !== 'active') fail('identity is not active');
        this._configure(target, event.payload);
        target.lastActivity = blockTime;
        break;
      }
      case 'inheritance.cancel': {
        if (target.status !== 'claim_pending') fail('no pending claim');
        target.status = 'active';
        target.claim = null;
        target.lastActivity = blockTime;
        break;
      }
      case 'key.rotate': {
        if (target.status !== 'active') fail('identity is not active');
        const p = event.payload ?? {};
        if (![1, 2, 3].includes(p.new_alg)) fail('invalid new algorithm');
        if (typeof p.new_public_key !== 'string' || typeof p.new_kem_public_key !== 'string') fail('new keys required');
        target.alg = p.new_alg;
        target.publicKey = p.new_public_key;
        target.kemPublicKey = p.new_kem_public_key;
        target.keyEpoch += 1;
        target.lastActivity = blockTime;
        break;
      }
      default:
        fail(`unsupported event type: ${event.type}`);
    }

    target.lastSeq = event.seq;
    this.events.set(eventId(event), { event, height, block_hash: null });
  }

  _register(event, height, blockTime) {
    const p = event.payload ?? {};
    if (![1, 2, 3].includes(p.alg)) fail('invalid algorithm');
    if (typeof p.public_key !== 'string' || typeof p.kem_public_key !== 'string' || typeof p.salt !== 'string') {
      fail('register payload requires alg, public_key, kem_public_key, salt');
    }
    const expected = identityId({ alg: p.alg, publicKey: p.public_key, salt: p.salt });
    if (event.identity !== expected) fail('identity id does not match public key');
    if (event.actor !== expected) fail('register signer mismatch');
    if (event.seq !== 0) fail('register seq must be 0');
    if (this.identities.has(expected)) fail('identity already exists');
    if (!verifyEvent(this.chainId, event, p.alg, p.public_key)) fail('bad register signature');
    const it = {
      id: expected,
      alg: p.alg,
      publicKey: p.public_key,
      kemPublicKey: p.kem_public_key,
      status: 'active',
      createdHeight: height,
      keyEpoch: 0,
      lastSeq: 0,
      lastActivity: blockTime,
      inheritance: null,
      claim: null,
    };
    this.identities.set(expected, it);
    this.events.set(eventId(event), { event, height, block_hash: null });
  }

  _configure(target, payload) {
    const { heirs, threshold, inactivity_seconds, grace_seconds } = payload ?? {};
    if (!Array.isArray(heirs) || heirs.length === 0) fail('heirs required');
    if (new Set(heirs).size !== heirs.length) fail('duplicate heirs');
    for (const h of heirs) {
      const ih = this.identities.get(h);
      if (!ih || ih.status === 'memorial') fail(`invalid heir: ${h}`);
    }
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > heirs.length) fail('invalid threshold');
    if (!Number.isInteger(inactivity_seconds) || inactivity_seconds < 0) fail('invalid inactivity');
    if (!Number.isInteger(grace_seconds) || grace_seconds < 0) fail('invalid grace');
    let memorial = null;
    if (payload?.memorial !== undefined && payload.memorial !== null) {
      const choice = payload.memorial;
      if (typeof choice !== 'object' || Array.isArray(choice)) fail('invalid memorial choice');
      if (!MEMORIAL_PLANS.has(choice.plan)) fail('invalid memorial plan');
      if (choice.visibility !== 'family' && choice.visibility !== 'public') {
        fail('invalid memorial visibility');
      }
      memorial = { plan: choice.plan, visibility: choice.visibility };
    }
    target.inheritance = { heirs, threshold, inactivity_seconds, grace_seconds, memorial };
  }

  _claim(event, target, height, blockTime) {
    const actor = this.identity(event.actor);
    if (!verifyEvent(this.chainId, event, actor.alg, actor.publicKey)) fail('bad claim signature');
    if (target.status !== 'active') fail('identity is not active');
    const cfg = target.inheritance;
    if (!cfg) fail('inheritance not configured');
    if (blockTime - target.lastActivity < cfg.inactivity_seconds) fail('inactivity period not reached');

    const p = event.payload ?? {};
    if (typeof p.death_proof_hash !== 'string' || !p.death_proof_hash) fail('death proof required');
    if (!Array.isArray(p.approvals)) fail('approvals required');
    const seen = new Set();
    for (const a of p.approvals) {
      if (!a || typeof a.heir !== 'string' || typeof a.signature !== 'string') fail('invalid approval');
      if (seen.has(a.heir)) fail('duplicate approval');
      if (!cfg.heirs.includes(a.heir)) fail('approval from non-heir');
      const heir = this.identity(a.heir);
      if (heir.status === 'memorial') fail('heir is memorial');
      if (!verify(heir.alg, a.signature, approvalDigest(this.chainId, target.id, p.death_proof_hash), heir.publicKey)) {
        fail('bad heir approval signature');
      }
      seen.add(a.heir);
    }
    if (seen.size < cfg.threshold) fail(`need ${cfg.threshold} approvals, got ${seen.size}`);

    target.status = 'claim_pending';
    target.claim = {
      claimant: event.actor,
      death_proof_hash: p.death_proof_hash,
      started_at: blockTime,
      grace_ends_at: blockTime + cfg.grace_seconds,
    };
    this.events.set(eventId(event), { event, height, block_hash: null });
  }

  _memorial(event, target, height, blockTime) {
    const actor = this.identity(event.actor);
    if (!verifyEvent(this.chainId, event, actor.alg, actor.publicKey)) fail('bad memorial signature');
    if (target.status !== 'claim_pending' || !target.claim) fail('no pending claim');
    if (blockTime < target.claim.grace_ends_at) fail('grace period not over');
    target.status = 'memorial';
    this.events.set(eventId(event), { event, height, block_hash: null });
  }

  _requireValidatorApprovals(approvals, digest) {
    if (!Array.isArray(approvals)) fail('validator approvals required');
    const seen = new Set();
    for (const approval of approvals) {
      if (!approval || typeof approval.validator !== 'string' || typeof approval.signature !== 'string') {
        fail('invalid validator approval');
      }
      if (seen.has(approval.validator)) fail('duplicate validator approval');
      const validator = this.genesis.validators.find((v) => v.address === approval.validator);
      if (!validator) fail('approval from non-validator');
      if (!verify(validator.alg, approval.signature, digest, validator.public_key)) {
        fail('bad validator approval signature');
      }
      seen.add(approval.validator);
    }
    const quorum = quorumSize(this.genesis.validators.length);
    if (seen.size < quorum) fail(`need ${quorum} validator approvals, got ${seen.size}`);
  }

  _registerNode(event, height, blockTime) {
    if (event.seq !== 0) fail('node event seq must be 0');
    const registrar = this.genesis.validators.find((v) => v.address === event.actor);
    if (!registrar) fail('node event must be signed by a genesis validator');
    if (!verifyEvent(this.chainId, event, registrar.alg, registrar.public_key)) {
      fail('bad node register signature');
    }
    const descriptor = event.payload?.descriptor;
    if (!verifyNodeDescriptor(descriptor)) fail('invalid node descriptor');
    if (descriptor.node_id !== event.identity) fail('node id mismatch');
    if (descriptor.roles.includes('validator')) fail('validator set is fixed by genesis');
    if (this.nodes.has(descriptor.node_id)) fail('node already registered');
    const digest = nodeApprovalDigest(
      this.chainId,
      'node.register',
      descriptor.node_id,
      nodeRegisterHash(descriptor),
    );
    this._requireValidatorApprovals(event.payload?.approvals, digest);
    this.nodes.set(descriptor.node_id, {
      ...structuredClone(descriptor),
      status: 'active',
      registered_height: height,
      registered_at: blockTime,
    });
    this.events.set(eventId(event), { event, height, block_hash: null });
  }

  _revokeNode(event, height, blockTime) {
    if (event.seq !== 0) fail('node event seq must be 0');
    const registrar = this.genesis.validators.find((v) => v.address === event.actor);
    if (!registrar) fail('node event must be signed by a genesis validator');
    if (!verifyEvent(this.chainId, event, registrar.alg, registrar.public_key)) {
      fail('bad node revoke signature');
    }
    const nodeId = event.payload?.node_id;
    if (nodeId !== event.identity) fail('node id mismatch');
    const node = this.nodes.get(nodeId);
    if (!node) fail('unknown node');
    if (node.status !== 'active') fail('node is not active');
    const reason = typeof event.payload?.reason === 'string' ? event.payload.reason : '';
    const digest = nodeApprovalDigest(
      this.chainId,
      'node.revoke',
      nodeId,
      nodeRevokeHash(nodeId, reason),
    );
    this._requireValidatorApprovals(event.payload?.approvals, digest);
    node.status = 'revoked';
    node.revoked_height = height;
    node.revoked_at = blockTime;
    node.revoke_reason = reason;
    this.events.set(eventId(event), { event, height, block_hash: null });
  }

  activeNodes(role = null) {
    return [...this.nodes.values()].filter(
      (node) => node.status === 'active' && (!role || node.roles.includes(role)),
    );
  }

  nodeDistribution(role = null) {
    const nodes = this.activeNodes(role);
    const counts = {};
    for (const node of nodes) counts[node.jurisdiction] = (counts[node.jurisdiction] ?? 0) + 1;
    return {
      role,
      total: nodes.length,
      countries: Object.keys(counts).sort(),
      counts,
    };
  }

  summary() {
    return {
      height: this.height,
      last_hash: this.lastHash,
      identities: this.identities.size,
      events: this.events.size,
      blobs: this.blobs.size,
      memorials: [...this.identities.values()].filter((i) => i.status === 'memorial').length,
      nodes: this.nodes.size,
      active_nodes: this.activeNodes().length,
    };
  }
}
