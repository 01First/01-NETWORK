#!/usr/bin/env node
// 01 Chain Genesis Candidate 0 reference devnet.
// This is a real cryptography reference, not a simulation: every event and block is signed.
import { mkdirSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { createGenesis, genesisState, makeBlock, applyBlock, verifyChain } from './chain.mjs';
import { createIdentity, createValidator, registerEvent, ownerEvent, actorEvent, makeApproval } from './identity.mjs';
import { BlobStore } from './blobstore.mjs';
import { blockHash } from './events.mjs';
import { quorumSize, proposerFor } from './consensus.mjs';
import { makeContribution, collectGenesis, verifyGenesis } from './ceremony.mjs';
import { ValidatorNode } from './network.mjs';
import { hex, hashBytes } from './crypto.mjs';
import {
  HttpStorageServer,
  HttpStorageClient,
  ErasureStorageCluster,
  EncryptedStorage,
  loadOrCreateStorageNodeIdentity,
} from './storage.mjs';

const DATA = join(process.cwd(), 'data');
mkdirSync(DATA, { recursive: true });

function writeJson(name, obj, mode) {
  writeFileSync(join(DATA, name), JSON.stringify(obj, null, 2), { mode: mode ?? 0o644 });
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (next && !next.startsWith('--')) {
      out[key] = next;
      i += 1;
    } else {
      out[key] = true;
    }
  }
  return out;
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(check, timeoutMs, label) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (check()) return;
    await delay(25);
  }
  throw new Error(`timeout waiting for ${label}`);
}

function init() {
  const validator = createValidator(1);
  const genesis = createGenesis({
    timestamp: 1790000000,
    validators: [validator],
  });
  writeJson('validator.json', validator, 0o600);
  writeJson('genesis.json', genesis);
  writeFileSync(join(DATA, 'genesis.hash'), genesis.hash + '\n');
  console.log(JSON.stringify({ genesis_hash: genesis.hash, validator: validator.address, chain_id: genesis.chain_id }, null, 2));
}

function demo() {
  const chainId = '01-genesis-0';
  const validator = createValidator(1);
  const genesis = createGenesis({
    chainId,
    timestamp: 1790000000,
    validators: [validator],
    params: { default_inactivity_seconds: 300, default_grace_seconds: 60 },
  });
  let state = genesisState(genesis);
  const blocks = [];
  const commit = (events, timestamp) => {
    const block = makeBlock({ state, validator, events, timestamp });
    state = applyBlock(genesis, state, block);
    blocks.push(block);
    return block;
  };

  const alice = createIdentity({ displayName: 'Alice' });
  const bob = createIdentity({ displayName: 'Bob' });
  const carol = createIdentity({ displayName: 'Carol' });
  const dave = createIdentity({ displayName: 'Dave' });

  // Block 1: register identities.
  commit([
    registerEvent(chainId, alice, 1000),
    registerEvent(chainId, bob, 1000),
    registerEvent(chainId, carol, 1000),
    registerEvent(chainId, dave, 1000),
  ], 1000);

  // Block 2: Alice records an encrypted life event. Node only gets ciphertext.
  const store = new BlobStore(join(DATA, 'blobs'));
  const plaintext = Buffer.from('2026-11-27 第一次把人生记录写进 01 链', 'utf8');
  const manifest = store.put(plaintext, alice.kemPublicKey);
  commit([
    ownerEvent(chainId, alice, 1, 'event.record', 1010, {
      content_hash: manifest.content_hash,
      manifest,
    }),
  ], 1010);

  // Block 3: Alice configures 2-of-3 inheritance.
  commit([
    ownerEvent(chainId, alice, 2, 'inheritance.configure', 1020, {
      heirs: [bob.id, carol.id, dave.id],
      threshold: 2,
      inactivity_seconds: 300,
      grace_seconds: 60,
    }),
  ], 1020);

  // Block 4: after inactivity, Bob claims with Bob + Carol approvals.
  const deathProof = 'death-cert-demo-hash';
  const approvals = [
    makeApproval(chainId, bob, alice.id, deathProof),
    makeApproval(chainId, carol, alice.id, deathProof),
  ];
  commit([
    actorEvent(chainId, bob, alice.id, 'inheritance.claim', 2000, {
      death_proof_hash: deathProof,
      approvals,
    }),
  ], 2000);

  // Block 5: grace period over, memorial state.
  commit([
    actorEvent(chainId, bob, alice.id, 'memorial.enter', 2100, {}),
  ], 2100);

  // A memorial identity can no longer write.
  let blocked = false;
  try {
    commit([ownerEvent(chainId, alice, 3, 'heartbeat', 2200, {})], 2200);
  } catch (e) {
    blocked = true;
  }

  const verified = verifyChain(genesis, blocks);
  const recovered = Buffer.from(store.get(manifest, alice.kemSecretKey)).toString('utf8');

  writeJson('genesis.json', genesis);
  writeJson('validator.json', validator, 0o600);
  writeJson('chain.json', blocks);
  writeFileSync(join(DATA, 'genesis.hash'), genesis.hash + '\n');

  const out = {
    chain_id: genesis.chain_id,
    genesis_hash: genesis.hash,
    blocks: blocks.length,
    state: verified.summary(),
    alice: alice.id,
    alice_status: verified.identities.get(alice.id)?.status,
    content_hash: manifest.content_hash,
    content_recovered: recovered,
    memorial_blocks_new_events: blocked,
    validator: validator.address,
    algorithm: 'ML-DSA-65',
  };
  console.log(JSON.stringify(out, null, 2));
  if (!blocked) throw new Error('memorial identity was able to write');
  if (recovered !== plaintext.toString('utf8')) throw new Error('content roundtrip failed');
  console.log('CHAIN_OK');
}

// 创世仪式：每个验证者本地生成密钥，只提交公钥自签名贡献。
function ceremonyInit(opts) {
  const chainId = opts['chain-id'] ?? '01-genesis-0';
  const name = opts.name ?? 'validator';
  const out = opts.out ?? join(DATA, 'ceremony');
  mkdirSync(out, { recursive: true });
  const validator = createValidator(1);
  const contribution = makeContribution(chainId, validator);
  writeFileSync(join(out, `${name}.keys.json`), JSON.stringify(validator, null, 2), { mode: 0o600 });
  writeFileSync(join(out, `${name}.contribution.json`), JSON.stringify(contribution, null, 2));
  console.log(JSON.stringify({
    name,
    address: validator.address,
    keys_file: join(out, `${name}.keys.json`),
    contribution_file: join(out, `${name}.contribution.json`),
  }, null, 2));
}

function ceremonyCollect(opts) {
  const chainId = opts['chain-id'] ?? '01-genesis-0';
  const timestamp = Number(opts.timestamp ?? Math.floor(Date.now() / 1000));
  const dir = opts.in ?? join(DATA, 'ceremony');
  const out = opts.out ?? DATA;
  const files = readdirSync(dir).filter((file) => file.endsWith('.contribution.json')).sort();
  if (files.length === 0) throw new Error(`no contributions in ${dir}`);
  const contributions = files.map((file) => JSON.parse(readFileSync(join(dir, file), 'utf8')));
  const genesis = collectGenesis({ chainId, timestamp, contributions });
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, 'genesis.json'), JSON.stringify(genesis, null, 2));
  writeFileSync(join(out, 'genesis.hash'), genesis.hash + '\n');
  const ceremony = {
    chain_id: chainId,
    created_at: timestamp,
    genesis_hash: genesis.hash,
    quorum: quorumSize(genesis.validators.length),
    validators: genesis.validators.map((validator) => validator.address),
  };
  writeFileSync(join(out, 'ceremony.json'), JSON.stringify(ceremony, null, 2));
  console.log(JSON.stringify(ceremony, null, 2));
}

function ceremonyVerify(opts) {
  const file = opts.genesis ?? join(DATA, 'genesis.json');
  const genesis = JSON.parse(readFileSync(file, 'utf8'));
  const hash = verifyGenesis(genesis);
  console.log(JSON.stringify({
    genesis_file: file,
    chain_id: genesis.chain_id,
    genesis_hash: hash,
    validators: genesis.validators.length,
    quorum: quorumSize(genesis.validators.length),
    constitution: genesis.constitution,
  }, null, 2));
  console.log('GENESIS_OK');
}

// 4 验证者真实 TCP 网络：出块、视图切换、停掉 1 个验证者后继续出块。
async function netDemo(opts) {
  const count = Number(opts.validators ?? 4);
  if (!Number.isInteger(count) || count < 4) throw new Error('net-demo requires at least 4 validators');
  const roundTimeoutMs = Number(opts['round-ms'] ?? 800);
  const verbose = Boolean(opts.verbose);
  const chainId = '01-genesis-net';

  const validators = Array.from({ length: count }, () => createValidator(1));
  const genesis = createGenesis({
    chainId,
    timestamp: 1790000000,
    validators,
    params: { default_inactivity_seconds: 300, default_grace_seconds: 60 },
  });
  verifyGenesis(genesis);

  const logger = verbose ? (line) => console.log(`[net] ${line}`) : () => {};
  const nodes = validators.map((validator) => new ValidatorNode({ genesis, validator, roundTimeoutMs, logger }));
  try {
    for (const node of nodes) await node.start();
    for (const node of nodes) {
      node.addPeers(nodes.filter((other) => other !== node).map((other) => ({ host: '127.0.0.1', port: other.port })));
    }
    await waitFor(() => nodes.every((node) => node.peerCount() >= count - 1), 10000, 'p2p mesh');

    const alice = createIdentity({ displayName: 'Alice' });
    nodes[0].submit(registerEvent(chainId, alice, Math.floor(Date.now() / 1000)));
    await waitFor(() => nodes.every((node) => node.height >= 1), 20000, 'block 1');
    if (new Set(nodes.map((node) => node.lastHash)).size !== 1) throw new Error('validators diverged at block 1');

    // 停掉高度 2 第 0 轮的真实提案人：验证视图切换与 3/4 法定人数。
    const nextProposer = proposerFor(genesis.validators, 2, 0);
    const offline = nodes.find((node) => node.validator.address === nextProposer.address);
    offline.stop();
    const online = nodes.filter((node) => node !== offline);
    online[0].submit(ownerEvent(chainId, alice, 1, 'heartbeat', Math.floor(Date.now() / 1000), {}));
    await waitFor(() => online.every((node) => node.height >= 2), 30000, 'block 2 with one offline validator');
    if (new Set(online.map((node) => node.lastHash)).size !== 1) throw new Error('online validators diverged at block 2');
    if (offline.height !== 1) throw new Error('offline validator must stay at height 1');

    const replayed = verifyChain(genesis, online[0].blocks);
    const output = {
      chain_id: chainId,
      genesis_hash: genesis.hash,
      validators: count,
      quorum: quorumSize(count),
      round_timeout_ms: roundTimeoutMs,
      block_1_hash: blockHash(online[0].blocks[0]),
      block_2_hash: blockHash(online[0].blocks[1]),
      heights: Object.fromEntries(nodes.map((node, index) => [`v${index}`, node.height])),
      offline: `v${nodes.indexOf(offline)}`,
      identities: replayed.identities.size,
      state_height: replayed.height,
    };
    console.log(JSON.stringify(output, null, 2));
    console.log('NETWORK_OK');
  } finally {
    for (const node of nodes) node.stop();
  }
}

// 纠删码存储演示：k 份数据 + m 份校验，停掉 m 个分片仍可恢复，再自动修复到满冗余。
async function storageDemo(opts) {
  const nodeCount = Number(opts.nodes ?? 22);
  const dataShards = Number(opts.data ?? 10);
  const parityShards = Number(opts.parity ?? 6);
  const shardCount = dataShards + parityShards;
  if (!Number.isInteger(nodeCount) || nodeCount < shardCount) {
    throw new Error(`nodes must be >= ${shardCount}`);
  }

  const root = join(DATA, 'storage-demo');
  const jurisdictions = ['SG', 'CH', 'JP', 'DE', 'US'];
  const servers = [];
  const clients = [];
  try {
    for (let i = 0; i < nodeCount; i += 1) {
      const server = new HttpStorageServer({ dir: join(root, `node-${i}`), port: 0 });
      await server.start();
      servers.push(server);
      clients.push(new HttpStorageClient(server.url, { jurisdiction: jurisdictions[i % jurisdictions.length] }));
    }

    const cluster = new ErasureStorageCluster({
      backends: clients,
      dataShards,
      parityShards,
      chunkSize: 4096,
      placementPolicy: { minCountries: 5, maxPerCountry: 4 },
    });
    const store = new EncryptedStorage(cluster);
    const alice = createIdentity({ displayName: 'Alice' });
    const plaintext = new TextEncoder().encode('01 chain 永久记录：这段内容以纠删码分布在多个独立节点。'.repeat(500));

    const manifest = await store.put(plaintext, alice.kemPublicKey);
    const auditBefore = await cluster.audit(manifest);

    const stopped = manifest.placements.slice(0, parityShards);
    for (const placement of stopped) {
      const index = clients.findIndex((client) => client.name === placement.backend);
      await servers[index].stop();
    }

    const auditDegraded = await cluster.audit(manifest);
    const recovered = await store.get(manifest, alice.kemSecretKey);

    const repaired = await cluster.repair(manifest);
    const auditRepaired = await cluster.audit(repaired);
    const recoveredAfterRepair = await store.get(repaired, alice.kemSecretKey);

    const distribution = (value) => {
      const counts = {};
      for (const placement of value.placements ?? []) {
        const country = placement.jurisdiction ?? 'XX';
        counts[country] = (counts[country] ?? 0) + 1;
      }
      return counts;
    };

    const output = {
      nodes: nodeCount,
      data_shards: dataShards,
      parity_shards: parityShards,
      content_hash: manifest.content_hash,
      shards_root: manifest.shards_root,
      shard_size: manifest.shard_size,
      placements_before: manifest.placements.length,
      jurisdictions_before: distribution(manifest),
      audit_before: {
        healthy: auditBefore.healthy,
        total: auditBefore.total,
        degraded: auditBefore.degraded,
      },
      stopped_shards: stopped.map((placement) => placement.index),
      audit_degraded: {
        healthy: auditDegraded.healthy,
        total: auditDegraded.total,
        readable: auditDegraded.readable,
        degraded: auditDegraded.degraded,
      },
      repair: repaired.repair,
      audit_repaired: {
        healthy: auditRepaired.healthy,
        total: auditRepaired.total,
        degraded: auditRepaired.degraded,
      },
      placements_after_repair: repaired.placements.length,
      jurisdictions_after_repair: distribution(repaired),
      plaintext_sha3: hex(hashBytes(plaintext)),
      recovered_ok: Buffer.from(recovered).equals(Buffer.from(plaintext)),
      recovered_after_repair_ok: Buffer.from(recoveredAfterRepair).equals(Buffer.from(plaintext)),
    };
    if (!output.recovered_ok || !output.recovered_after_repair_ok) {
      throw new Error('recovered plaintext does not match');
    }
    console.log(JSON.stringify(output, null, 2));
    console.log('STORAGE_OK');
  } finally {
    await Promise.all(servers.map((server) => server.stop()));
  }
}

async function storageNode(opts) {
  const dir = opts.dir ?? join(DATA, 'storage', 'node-0');
  const host = opts.host ?? '127.0.0.1';
  const port = Number(opts.port ?? 8700);
  const tls = opts['tls-key'] && opts['tls-cert']
    ? { key: opts['tls-key'], cert: opts['tls-cert'] }
    : null;
  const identity = loadOrCreateStorageNodeIdentity(opts.identity ?? join(dir, 'node-key.json'));
  const server = new HttpStorageServer({ dir, host, port, tls, identity });
  await server.start();
  console.log(JSON.stringify({
    url: server.url,
    dir,
    node_id: identity.nodeId,
    public_key: identity.publicKey,
    tls: Boolean(tls),
  }, null, 2));
  console.log('STORAGE_NODE_READY');
  await new Promise((resolve) => {
    const shutdown = () => server.stop().finally(resolve);
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
}

try {
  const cmd = process.argv[2] || 'demo';
  const opts = parseArgs(process.argv.slice(3));
  if (cmd === 'init') init();
  else if (cmd === 'demo') demo();
  else if (cmd === 'ceremony-init') ceremonyInit(opts);
  else if (cmd === 'ceremony-collect') ceremonyCollect(opts);
  else if (cmd === 'ceremony-verify') ceremonyVerify(opts);
  else if (cmd === 'net-demo') await netDemo(opts);
  else if (cmd === 'storage-demo') await storageDemo(opts);
  else if (cmd === 'storage-node') await storageNode(opts);
  else {
    console.error(`unknown command: ${cmd}`);
    process.exit(2);
  }
} catch (e) {
  console.error('FAILED:', e.message);
  process.exit(1);
}
