// 01 Chain 多验证者节点：真实 TCP P2P 传输 + BFT 共识 + 交易内存池。
// 每个区块、每一张选票、每条提案都用 ML-DSA 签名；节点间通过长度前缀的 DAG-CBOR 帧通信。
import net from 'node:net';
import { encode, decode, sign, verify } from './crypto.mjs';
import { eventId, blockHash } from './events.mjs';
import { applyBlock, genesisState, makeBlock } from './chain.mjs';
import {
  quorumSize,
  proposerFor,
  signProposal,
  verifyProposal,
  signVote,
  verifyVote,
  VoteTally,
} from './consensus.mjs';

const MAX_FRAME_BYTES = 8 * 1024 * 1024;
const HANDSHAKE_SKEW_SECONDS = 300;

function encodeFrame(message) {
  const body = encode(message);
  const framed = Buffer.allocUnsafe(4 + body.length);
  framed.writeUInt32BE(body.length, 0);
  framed.set(body, 4);
  return framed;
}

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

function helloDigest(chainId, validator, timestamp) {
  return encode({ domain: '01:p2p-hello:v1', chain_id: chainId, validator, timestamp });
}

export class ValidatorNode {
  constructor({
    genesis,
    validator,
    host = '127.0.0.1',
    listenPort = 0,
    roundTimeoutMs = 2000,
    logger = () => {},
    onCommit = () => {},
  }) {
    this.genesis = genesis;
    this.chainId = genesis.chain_id;
    this.validator = validator;
    this.host = host;
    this.listenPort = listenPort;
    this.port = null;
    this.roundTimeoutMs = roundTimeoutMs;
    this.logger = logger;
    this.onCommit = onCommit;

    this.validators = genesis.validators.map((v) => ({
      alg: v.alg,
      public_key: v.public_key,
      address: v.address,
    }));
    this.byAddress = new Map(this.validators.map((v) => [v.address, v]));
    this.quorum = quorumSize(this.validators.length);

    this.state = genesisState(genesis);
    this.blocks = [];
    this.quorumCerts = new Map();
    this.mempool = new Map();
    this.seenEvents = new Set();

    this.step = 'idle'; // idle | propose | precommit（prevote 与 propose 共用阶段）
    this.round = 0;
    this.prevotes = new VoteTally();
    this.precommits = new VoteTally();
    this.proposals = new Map();
    this.locked = null;

    this.server = null;
    this.sockets = new Set();
    this.peerSockets = new Map();
    this.dialTimers = new Set();
    this.roundTimer = null;
    this.stopped = false;
  }

  get height() {
    return this.state.height;
  }

  get lastHash() {
    return this.state.lastHash;
  }

  peerCount() {
    let count = 0;
    for (const socket of this.sockets) if (socket._peer) count += 1;
    return count;
  }

  async start() {
    await new Promise((resolve, reject) => {
      this.server = net.createServer((socket) => this._attach(socket));
      this.server.once('error', reject);
      this.server.listen(this.listenPort, this.host, () => {
        this.server.removeListener('error', reject);
        this.port = this.server.address().port;
        this.logger(`node ${this.validator.address.slice(0, 12)} listen ${this.host}:${this.port}`);
        resolve();
      });
    });
    return this;
  }

  addPeers(peers) {
    for (const peer of peers) this._dial(peer);
  }

  // 从本地持久化区块恢复状态（不触发 onCommit，避免重复落盘）。
  loadBlocks(blocks) {
    for (const block of blocks) {
      this.state = applyBlock(this.genesis, this.state, block);
      this.blocks.push(block);
      for (const event of block.events) this.seenEvents.add(eventId(event));
    }
    return this;
  }

  stop() {
    this.stopped = true;
    if (this.roundTimer) {
      clearTimeout(this.roundTimer);
      this.roundTimer = null;
    }
    for (const timer of this.dialTimers) clearTimeout(timer);
    this.dialTimers.clear();
    for (const socket of this.sockets) socket.destroy();
    this.sockets.clear();
    this.peerSockets.clear();
    if (this.server) {
      this.server.close();
      this.server = null;
    }
  }

  // 提交交易：本地入池并广播；提案人出块时会重新做完整状态校验。
  submit(event) {
    const id = eventId(event);
    if (this.seenEvents.has(id) || this.mempool.has(id)) return id;
    this.mempool.set(id, event);
    this._broadcast({ t: 'tx', event });
    this.logger(`node ${this.validator.address.slice(0, 12)} mempool +1 (${this.mempool.size})`);
    this._maybeStartRound();
    return id;
  }

  // 批量入池后只启动一轮，保证同一批事件进入同一个区块。
  submitBatch(events) {
    if (!Array.isArray(events) || events.length === 0) throw new Error('events required');
    const ids = [];
    for (const event of events) {
      const id = eventId(event);
      ids.push(id);
      if (this.seenEvents.has(id) || this.mempool.has(id)) continue;
      this.mempool.set(id, event);
      this._broadcast({ t: 'tx', event });
    }
    this.logger(`node ${this.validator.address.slice(0, 12)} mempool +${ids.length} (${this.mempool.size})`);
    this._maybeStartRound();
    return ids;
  }

  _dial(peer) {
    if (this.stopped) return;
    const socket = net.connect({ host: peer.host, port: peer.port });
    socket.setKeepAlive(true, 30_000);
    let scheduled = false;
    const redial = () => {
      if (this.stopped || scheduled) return;
      scheduled = true;
      const timer = setTimeout(() => {
        this.dialTimers.delete(timer);
        this._dial(peer);
      }, 1_000);
      timer.unref?.();
      this.dialTimers.add(timer);
    };
    socket.on('error', redial);
    socket.once('connect', () => {
      socket.removeListener('error', redial);
      socket.on('error', () => {});
      this._attach(socket);
    });
    socket.on('close', redial);
  }

  _attach(socket) {
    if (this.stopped) {
      socket.destroy();
      return;
    }
    socket._buffer = Buffer.alloc(0);
    socket._peer = null;
    socket.setNoDelay(true);
    socket.setKeepAlive(true, 30_000);
    this.sockets.add(socket);
    socket.on('data', (chunk) => this._onData(socket, chunk));
    socket.on('error', () => {});
    socket.on('close', () => {
      this.sockets.delete(socket);
      if (socket._peer && this.peerSockets.get(socket._peer) === socket) {
        this.peerSockets.delete(socket._peer);
      }
    });
    const timestamp = nowSeconds();
    this._send(socket, {
      t: 'hello',
      chain_id: this.chainId,
      validator: this.validator.address,
      timestamp,
      sig: sign(
        this.validator.alg,
        helloDigest(this.chainId, this.validator.address, timestamp),
        this.validator.secretKey,
      ),
    });
  }

  _send(socket, message) {
    if (!socket || socket.destroyed) return;
    try {
      socket.write(encodeFrame(message));
    } catch {
      socket.destroy();
    }
  }

  _broadcast(message) {
    for (const socket of this.sockets) this._send(socket, message);
  }

  _onData(socket, chunk) {
    socket._buffer = Buffer.concat([socket._buffer, chunk]);
    while (socket._buffer.length >= 4) {
      const length = socket._buffer.readUInt32BE(0);
      if (length > MAX_FRAME_BYTES) {
        socket.destroy();
        return;
      }
      if (socket._buffer.length < 4 + length) return;
      const body = socket._buffer.subarray(4, 4 + length);
      socket._buffer = socket._buffer.subarray(4 + length);
      let message;
      try {
        message = decode(body);
      } catch {
        socket.destroy();
        return;
      }
      try {
        this._handle(socket, message);
      } catch (error) {
        this.logger(`node ${this.validator.address.slice(0, 12)} rejected message: ${error.message}`);
      }
    }
  }

  _handle(socket, message) {
    if (!message || typeof message !== 'object') return;
    if (message.t === 'hello') return this._handleHello(socket, message);
    if (!socket._peer) return;
    switch (message.t) {
      case 'tx':
        return this._handleTx(message);
      case 'proposal':
        return this._handleProposal(message);
      case 'prevote':
      case 'precommit':
        return this._handleVote(message);
      case 'commit':
        return this._handleCommit(message);
      case 'status':
        return this._handleStatus(socket, message);
      case 'sync-request':
        return this._handleSyncRequest(socket, message);
      case 'sync':
        return this._handleSync(socket, message);
      default:
        return;
    }
  }

  _handleHello(socket, message) {
    if (message.chain_id !== this.chainId) {
      socket.destroy();
      return;
    }
    const validator = this.byAddress.get(message.validator);
    if (!validator) {
      socket.destroy();
      return;
    }
    if (Math.abs(nowSeconds() - message.timestamp) > HANDSHAKE_SKEW_SECONDS) {
      socket.destroy();
      return;
    }
    const digest = helloDigest(this.chainId, message.validator, message.timestamp);
    let ok = false;
    try {
      ok = verify(validator.alg, message.sig, digest, validator.public_key);
    } catch {
      ok = false;
    }
    if (!ok) {
      socket.destroy();
      return;
    }
    if (message.validator === this.validator.address) {
      socket.destroy();
      return;
    }
    socket._peer = message.validator;
    this.peerSockets.set(message.validator, socket);
    this.logger(`node ${this.validator.address.slice(0, 12)} peer ${message.validator.slice(0, 12)}`);
    this._send(socket, { t: 'status', height: this.state.height });
  }

  _handleTx(message) {
    const event = message.event;
    if (!event || typeof event !== 'object') return;
    let id;
    try {
      id = eventId(event);
    } catch {
      return;
    }
    if (this.seenEvents.has(id) || this.mempool.has(id)) return;
    this.mempool.set(id, event);
    this.logger(`node ${this.validator.address.slice(0, 12)} mempool +1 (${this.mempool.size})`);
    this._maybeStartRound();
  }

  _maybeStartRound() {
    if (this.stopped || this.step !== 'idle') return;
    if (this.mempool.size === 0) return;
    this._startRound(0);
  }

  _startRound(round) {
    this.round = round;
    this.step = 'propose';
    this.prevotes.clear();
    this.precommits.clear();
    this.proposals.clear();
    this._armTimer();
    const proposer = proposerFor(this.validators, this.state.height + 1, round);
    if (proposer.address === this.validator.address) this._propose();
  }

  _armTimer() {
    if (this.roundTimer) clearTimeout(this.roundTimer);
    this.roundTimer = setTimeout(() => {
      this.roundTimer = null;
      this._onRoundTimeout();
    }, this.roundTimeoutMs);
  }

  _onRoundTimeout() {
    if (this.stopped || this.step === 'idle') return;
    this.logger(`node ${this.validator.address.slice(0, 12)} round timeout h=${this.state.height + 1} r=${this.round}`);
    this._startRound(this.round + 1);
  }

  _propose() {
    const height = this.state.height + 1;
    const timestamp = nowSeconds();
    const events = [];
    const trial = this.state.clone();
    for (const event of this.mempool.values()) {
      try {
        trial.applyEvent(event, height, timestamp);
        events.push(event);
      } catch {
        // 缺少前置事件或暂时无效，保留到下一个区块再试。
      }
    }
    if (events.length === 0) {
      this._goIdle();
      return;
    }
    const block = makeBlock({ state: this.state, validator: this.validator, events, timestamp });
    const proposal = signProposal(this.chainId, { height, round: this.round, block }, this.validator);
    this._broadcast(proposal);
    this._handleProposal(proposal);
  }

  _handleProposal(message) {
    if (this.step !== 'propose') return;
    const height = this.state.height + 1;
    if (message.height !== height) return;
    // 跟随更高轮次：节点重启或网络抖动会让各节点轮次错开，若不跟随，投票永远凑不齐 quorum。
    if (message.round > this.round) this._startRound(message.round);
    if (message.round !== this.round) return;
    const proposer = proposerFor(this.validators, height, this.round);
    if (message.proposer !== proposer.address) return;
    const validator = this.byAddress.get(message.proposer);
    if (!validator) return;
    if (!verifyProposal(this.chainId, message, validator)) {
      this._castVote('prevote', null);
      return;
    }
    // 提案时间不得明显超前于本地时钟，避免恶意提案人用未来时间提前触发继承计时。
    // 该检查只作用于实时共识；历史区块重放只执行单调递增校验。
    if (!Number.isInteger(message.block.timestamp) || message.block.timestamp > Math.floor(Date.now() / 1000) + 300) {
      this._castVote('prevote', null);
      return;
    }
    if (this.locked && this.locked.height === height && this.locked.hash !== message.block_hash) {
      this._castVote('prevote', null);
      return;
    }
    try {
      applyBlock(this.genesis, this.state, message.block);
    } catch {
      this._castVote('prevote', null);
      return;
    }
    this.proposals.set(message.block_hash, message.block);
    this._castVote('prevote', message.block_hash);
  }

  _castVote(type, blockHashValue) {
    const vote = signVote(
      this.chainId,
      { height: this.state.height + 1, round: this.round, type, blockHash: blockHashValue },
      this.validator,
    );
    this._handleVote(vote);
    this._broadcast(vote);
  }

  _handleVote(vote) {
    const height = this.state.height + 1;
    if (vote.height !== height) return;
    // 与提案同理：收到更高轮次的选票时先对齐轮次，避免各节点轮次分叉后互相忽略。
    if (vote.round > this.round) this._startRound(vote.round);
    if (vote.round !== this.round) return;
    const validator = this.byAddress.get(vote.voter);
    if (!validator || !verifyVote(this.chainId, vote, validator)) return;

    if (vote.t === 'prevote') {
      if (!this.prevotes.add(vote)) return;
      if (vote.block_hash === null) {
        if (this.prevotes.hasQuorum(null, this.quorum)) this._startRound(this.round + 1);
        return;
      }
      if (this.step === 'propose' && this.proposals.has(vote.block_hash) && this.prevotes.hasQuorum(vote.block_hash, this.quorum)) {
        this.step = 'precommit';
        this.locked = { height, hash: vote.block_hash };
        this._castVote('precommit', vote.block_hash);
      }
      return;
    }

    if (!this.precommits.add(vote)) return;
    if (this.step === 'idle' || vote.block_hash === null) return;
    if (!this.precommits.hasQuorum(vote.block_hash, this.quorum)) return;
    const block = this.proposals.get(vote.block_hash);
    if (block) this._commit(block, vote.block_hash);
  }

  _quorumCertificate(blockHashValue) {
    const votes = this.precommits.list(blockHashValue);
    if (votes.length < this.quorum) return null;
    return {
      height: this.state.height + 1,
      block_hash: blockHashValue,
      votes: votes.map((vote) => ({ ...vote })),
    };
  }

  _verifyQuorumCertificate(qc, height) {
    if (!qc || qc.height !== height || typeof qc.block_hash !== 'string') return false;
    if (!Array.isArray(qc.votes)) return false;
    if (qc.votes.length < this.quorum) return false;
    const seen = new Set();
    for (const vote of qc.votes) {
      if (vote.t !== 'precommit' || vote.height !== height) return false;
      if (vote.block_hash !== qc.block_hash) return false;
      const validator = this.byAddress.get(vote.voter);
      if (!validator || seen.has(vote.voter)) return false;
      if (!verifyVote(this.chainId, vote, validator)) return false;
      seen.add(vote.voter);
    }
    return seen.size >= this.quorum;
  }

  _commit(block, blockHashValue) {
    const qc = this._quorumCertificate(blockHashValue);
    if (!qc) return;
    this._applyCommitted(block, qc);
    this._broadcast({ t: 'commit', height: block.height, block, qc });
    this.logger(`node ${this.validator.address.slice(0, 12)} committed h=${block.height} ${blockHashValue.slice(0, 16)}`);
    this._maybeStartRound();
  }

  _applyCommitted(block, qc = null) {
    this.state = applyBlock(this.genesis, this.state, block);
    this.blocks.push(block);
    if (qc) this.quorumCerts.set(block.height, qc);
    for (const event of block.events) {
      const id = eventId(event);
      this.seenEvents.add(id);
      this.mempool.delete(id);
    }
    this._goIdle();
    this.round = 0;
    this.onCommit(block);
  }

  _goIdle() {
    this.step = 'idle';
    this.locked = null;
    this.proposals.clear();
    this.prevotes.clear();
    this.precommits.clear();
    if (this.roundTimer) {
      clearTimeout(this.roundTimer);
      this.roundTimer = null;
    }
  }

  _handleCommit(message) {
    const block = message.block;
    const qc = message.qc;
    if (!block || block.height !== this.state.height + 1) return;
    if (!this._verifyQuorumCertificate(qc, block.height)) return;
    if (qc.block_hash !== blockHash(block)) return;
    try {
      this._applyCommitted(block, qc);
    } catch (error) {
      this.logger(`node ${this.validator.address.slice(0, 12)} commit rejected: ${error.message}`);
      return;
    }
    this.logger(`node ${this.validator.address.slice(0, 12)} synced h=${block.height}`);
    this._maybeStartRound();
  }

  // 分区恢复：落后节点在握手后拿到对方高度，凭 2/3+ 签名的 QC 逐块追赶。
  _handleStatus(socket, message) {
    if (!Number.isInteger(message.height) || message.height <= this.state.height) return;
    this._send(socket, { t: 'sync-request', from: this.state.height + 1 });
  }

  _handleSyncRequest(socket, message) {
    const from = Number(message.from);
    if (!Number.isInteger(from) || from < 1 || from > this.state.height + 1) return;
    const entries = [];
    for (const block of this.blocks) {
      if (block.height < from) continue;
      const qc = this.quorumCerts.get(block.height);
      if (!qc) break;
      entries.push({ block, qc });
      if (entries.length >= 256) break;
    }
    if (entries.length > 0) this._send(socket, { t: 'sync', entries });
  }

  _handleSync(socket, message) {
    if (!Array.isArray(message.entries)) return;
    for (const entry of message.entries) {
      const block = entry?.block;
      const qc = entry?.qc;
      if (!block || block.height !== this.state.height + 1) break;
      if (!this._verifyQuorumCertificate(qc, block.height)) break;
      if (qc.block_hash !== blockHash(block)) break;
      try {
        this._applyCommitted(block, qc);
      } catch {
        break;
      }
      this.logger(`node ${this.validator.address.slice(0, 12)} caught up h=${block.height}`);
    }
    this._maybeStartRound();
  }
}
