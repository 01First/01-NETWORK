# 01 Chain Protocol Spec v1.1（01-mainnet-1 主网更正版）

> **v1.1 更正说明（2026-11-29）**：本版仅更正 §4 创世结构示例：将误写的 `chain_id: "01-genesis-0"` 改为主网实际值 `01-mainnet-1`，并把示例中的占位时间、文档哈希与 constitution 字段替换为 `genesis/01-mainnet-1/genesis.json` 的真实值。v1.0 仍是写入创世宪法与 Block 1 的锚定版本（SHA-256 `9e167ef5a21de18188e6b753c13b21d665f91ae89e50447fd39329b44c70e2f5`），其正文与哈希均未改动；本版不替代创世记录。

状态：`01-mainnet-1` 已于 2026-11-29 创世，5 国 5 验证者，quorum 4。  
目标：抗量子、内容隐私（01 不可读，元数据公开）、永久记录、永久传承。  
范围：身份、人生事件、继承、加密存储锚定。  
不包含：链上资产、加密支付、稳定币；中国区法币收款由应用层持牌渠道处理，不属于链本身。

---

## 1. 设计原则

1. 从创世就是 PQC，不依赖 ECDSA。
2. 01 节点只存密文，没有主密钥、没有托管、没有后门。
3. 身份 ID 永久不变，密钥可轮换。
4. 宪法层冻结：无管理员、无升级权限、无增发。
5. 链上只放承诺：事件头、哈希、继承状态；原文在链下加密。
6. 中国版开放，但只做持牌法币收款；不编译链上资产与加密支付模块。

---

## 2. 密码套件

| 用途 | 算法 | 说明 |
|---|---|---|
| 账户主签名 | ML-DSA-65（FIPS 204） | 默认，公钥 1952 B，签名 3309 B |
| 备份/高价值 | SLH-DSA-SHA2-128s（FIPS 205） | 创世注册表预置，公钥 32 B，签名 7856 B |
| 高安全账户 | ML-DSA-87 | 预置可选，公钥 2592 B，签名 4627 B |
| 内容密钥封装 | ML-KEM-768（FIPS 203） | 封装每条内容的内容密钥 |
| 对称加密 | XChaCha20-Poly1305 | 内容与本地密钥 |
| 哈希 | SHA3-256 | 事件、区块、地址、承诺 |
| 编码 | DAG-CBOR | 确定性编码，签名与哈希的唯一格式 |

不进入 01 链共识：ECDSA、Ed25519、RSA。  
链下旧地址绑定与混合签名属于规划中的迁移工具，参考实现尚未包含。

---

## 3. 地址与 ID

- 01 ID：`01id1...`，由 `SHA3-256(DAG-CBOR({domain:"01:id:v1", alg, publicKey, salt}))` 经 bech32m 编码。
- ID 只在注册时由初始签名公钥和盐生成，**密钥轮换后 ID 不变**。
- 验证者地址：`01val1...`，由验证者公钥生成。
- 事件与区块签名都带域分离：`01:event:v1`、`01:block:v1`、`01:inherit-claim-approval:v1`。

---

## 4. 创世结构

```json
{
  "chain_id": "01-mainnet-1",
  "protocol_version": "1.0.0",
  "created_at": 1795935670,
  "algorithm_registry": [
    {"id": 1, "name": "ML-DSA-65"},
    {"id": 2, "name": "SLH-DSA-SHA2-128s"},
    {"id": 3, "name": "ML-DSA-87"}
  ],
  "validators": [
    {"alg": 1, "public_key": "<ML-DSA-65 公钥，完整值见 genesis.json>", "address": "01val1ckcapssstpu7s0hj5mr4hg7fmx297kr8uxn4afql0fzvljspwaes0szg0u"},
    {"alg": 1, "public_key": "<ML-DSA-65 公钥，完整值见 genesis.json>", "address": "01val1f2ya37lg4lxp6swjq0jffanmw634th2avgmdlkycwdjznvf0vdms5scrjl"},
    {"alg": 1, "public_key": "<ML-DSA-65 公钥，完整值见 genesis.json>", "address": "01val1pgtha8zp7gn379ct9w495cqyrus32rvkwujmqz9230l9qgfy33tq2j3dxf"},
    {"alg": 1, "public_key": "<ML-DSA-65 公钥，完整值见 genesis.json>", "address": "01val1ulhw3fah4cygeppfu273vdfvllm5nzmhmtcuk0afxxj0hvcenxrq9pz5q7"},
    {"alg": 1, "public_key": "<ML-DSA-65 公钥，完整值见 genesis.json>", "address": "01val1yf6duj7wcpr4gujw7z45qj4q0sur37rs62d4fp7jpr067v4r937s0dq7kp"}
  ],
  "params": {
    "block_time_seconds": 3,
    "max_block_bytes": 1048576,
    "max_event_bytes": 65536,
    "default_inactivity_seconds": 31536000,
    "default_grace_seconds": 7776000,
    "legacy_claim_deadline_height": 10512000
  },
  "constitution": {
    "no_admin_keys": true,
    "no_protocol_upgrade": true,
    "ecdsa_in_consensus": false,
    "transferable_native_token": false,
    "privacy": "client-side-encryption-only",
    "identity_model": "immutable-id-rotatable-keys",
    "whitepaper_version": "1.0",
    "whitepaper_sha256": "031f8d4683511720bd75f79e8735b60c99e960042749596d867d0c5d437ada20",
    "paper_sha256": "9e167ef5a21de18188e6b753c13b21d665f91ae89e50447fd39329b44c70e2f5"
  },
  "hash": "09d089c5b52a4c76c27675915d1414ad6d16d9a8f8c3f7207edf4e5adcfac4dc"
}
```

主网实际值：`chain_id=01-mainnet-1`，`created_at=1795935670`（2026-11-29T07:01:10Z），genesis hash `09d089c5b52a4c76c27675915d1414ad6d16d9a8f8c3f7207edf4e5adcfac4dc`。完整创世文件、5 个验证者公钥与地址见 `chain/genesis/01-mainnet-1/genesis.json`；上面的公钥字段为可读性省略，地址与 `genesis.json` 一致。

节点启动时加载创世文件并以该哈希初始化链状态；主网创世哈希固定在发布产物与节点配置中。任何人可 fork，但改不了原链。

**文档承诺**：主网创世块必须包含白皮书与论文的 SHA-256。这两份文档必须在创世仪式前定稿并冻结，哈希进入创世体后不可修改。

**v1.0 锚定**：创世宪法中的 `paper_sha256` 是 v1.0 论文（`9e167ef5…e2f5`）。v1.1 是创世后的文档更正，不改变该字段，也不改变创世哈希；创世记录仍指向 v1.0。

**顺序约束**：白皮书不能包含创世哈希（创世哈希依赖白皮书哈希，会形成自指）。正确顺序是：白皮书定稿 → 计算 SHA-256 → 写入创世 → 生成创世哈希 → 另行发布“创世记录”页公布 genesis hash 与文档哈希。

**创世后锚定**：创世宪法内嵌白皮书与论文哈希（`whitepaper_sha256`、`paper_sha256`）；审计报告以发布产物形式公示，链上事件类型未定义，不承诺写入区块。

**时间约束**：区块时间必须单调不减；实时共识阶段验证者拒绝比本地时钟超前 300 秒以上的提案。历史重放只执行单调性校验，保证不同机器结果一致。

---

## 5. 事件格式

```json
{
  "type": "event.record",
  "identity": "01id1...",
  "actor": "01id1...",
  "seq": 1,
  "timestamp": 1010,
  "payload": {},
  "signature": "..."
}
```

签名消息：`DAG-CBOR({domain:"01:event:v1", chain_id, type, identity, actor, seq, timestamp, payload})`。

事件类型：

| 类型 | 签名者 | 作用 |
|---|---|---|
| `identity.register` | 新身份 | 注册 ID、签名公钥、KEM 公钥、盐 |
| `event.record` | 身份本人 | 记录加密事件，更新活跃时间 |
| `heartbeat` | 身份本人 | 重置失联计时；可取消待继承 |
| `inheritance.configure` | 身份本人 | 设置继承人、门限、失联期、宽限期 |
| `inheritance.claim` | 任一继承人 | 提交死亡证明哈希与 k 份继承人批准 |
| `inheritance.cancel` | 身份本人 | 取消待继承，恢复活跃 |
| `memorial.enter` | 任一身份 | 宽限期结束后进入纪念模式 |
| `key.rotate` | 身份本人（旧钥） | 轮换签名与 KEM 密钥，ID 不变 |

扩展事件（已实现，属于“只增不改”的扩展层）：

| 类型 | 签名者 | 作用 |
|---|---|---|
| `record.publish` / `record.visibility` | 身份本人 | 记录公开/不公开/私密状态 |
| `namespace.create` / `namespace.anchor` | 身份本人 | 个人/创作者/机构/项目分区与 Merkle 锚定 |
| `stream.anchor` | 身份本人 | 高速通道收据批次锚定 |
| `will.publish` | 身份本人 | 遗嘱存证 |
| `announcement.publish` | 身份本人 | 机构公告 |
| `work.publish` | 身份本人 | 作品存证 |
| `ip.claim` | 身份本人 | 知识产权存证 |
| `contract.sign` / `contract.fulfill` / `contract.accept` | 合同各方 | 合同签署、履约与验收 |
| `social.friend` / `social.block` / `social.group` / `social.follow` | 身份本人 | 好友、屏蔽、群组、关注 |
| `node.register` / `node.revoke` | 创世验证者（2/3+ 批准） | 基础设施节点注册与吊销 |

序号：注册为 0，本人事件严格递增；继承申请与纪念事件忽略序号。

---

## 6. 状态机

身份状态：`active → claim_pending → memorial`，`claim_pending` 可被本人心跳取消回 `active`。

- `event.record` 仅 `active`。
- `heartbeat` 在 `active` 或 `claim_pending` 有效。
- `inheritance.claim` 要求：已配置继承、超过失联期、至少 k 个不同继承人的有效批准。
- `memorial.enter` 要求：`claim_pending` 且宽限期已过。
- `key.rotate` 仅 `active`，旧钥签名，更新后旧钥立即失效，ID 与事件历史不变。
- `memorial` 后任何本人事件都被拒绝。

---

## 7. 继承协议

1. 注册时或之后配置：继承人列表、k-of-n 门限、失联期、宽限期。
2. 用户主密钥用 Shamir 在 GF(256) 上分片，n 片；每片用继承人的 ML-KEM 公钥封装，存链下或链上密文；链上只存分片承诺。
3. 任何本人事件都刷新心跳。
4. 超过失联期后，继承人可发起 `inheritance.claim`，附死亡证明哈希与至少 k 个继承人签名批准。
5. 链上只验证“k 个不同继承人批准”，不接触分片明文。
6. 宽限期内本人一次心跳即可取消。
7. 宽限期结束进入 `memorial`，继承人用 k 份分片在链下重建主密钥，解密内容。
8. 身份不可继承，记忆可以继承。

死亡证明：v1 存哈希；v2 接政府/公证 oracle 与零知识证明。  
01 不持有分片、不托管密钥、不参与解密。

---

## 8. 永久存储

- 内容在设备上加密，得到密文；密文哈希上链。
- 事件 payload 带 `content_hash` 与 `manifest`：大小、nonce、KEM 封装的内容密钥、存储指针。
- 目标架构：密文存 Arweave（endowment）+ 01 存储节点 + 至少 3 个地理区域，纠删码；当前参考实现只在测试环境验证 01 存储节点与纠删码，Arweave 尚未接入。
- 定期 proof-of-retrievability，证明数据可读。
- 链上永远不存明文、不存明文索引。

---

## 9. 经济模型

- 01 链**没有可转让原生代币**，创世宪法固定 `transferable_native_token=false`。
- 01 积分（01 Credit）是 App 层的服务积分，不是链上资产，不可转让、不可提现、不与法币挂钩；仅用于兑换 App 内的存储、纪念等服务。当前为规划中，链上未实现。
- 验证者与存储节点由基金会 endowment 和存储费/服务费支付；链本身没有 gas 费。

---

## 10. 治理与不可变性

- 无管理员私钥、无代理合约、无紧急暂停、无协议升级入口。
- 宪法层冻结：密码套件、事件校验、继承状态机、创世参数、算法注册表。
- 扩展层只增不改，但必须显式注册：新事件类型需在节点升级中登记模板后才可上链；未注册类型整块拒绝，避免不同版本对同一事件做出不同解释而产生状态分叉。
- 客户端、UI、搜索、AI、存储后端可独立迭代，不需要改协议。
- 共识 bug 只能硬分叉或开新链；这是不可变性的代价。

---

## 11. 算法迁移与日落

- 创世注册 ML-DSA-65（主）、SLH-DSA-SHA2-128s（备）、ML-DSA-87（高安全）。
- 新算法不能后加；换算法只能用已注册算法做密钥轮换。
- 旧 ECDSA 地址认领参数已预留（主网后 12 个月 / 高度 10512000），但认领功能尚未实现；主网前必须实现或删除该参数。
- 若 ML-DSA 被破：新账户切 SLH-DSA；老账户用 `key.rotate` 迁移。
- 密钥分片、恢复与未来的门限签名属于客户端密钥管理，不属于链上协议；只要最终签名可由已注册公钥验证，可随 App 升级，无需修改创世或硬分叉。
- 若两种都被破：开新链，旧链记录仍在。

---

## 12. 威胁模型

01 能防：
- 服务器被黑：节点只有密文，没有主密钥。
- 未来量子攻击：签名与 KEM 都是 PQC。
- 单点作恶：无管理员、无后门、继承需 k 个继承人批准。
- 数据篡改：事件与区块签名、哈希链。

01 不能防：
- 用户设备被控、钥匙被窃。
- 用户丢钥匙且未配置继承。
- 元数据侧信道（时间、大小）；v1 只做最小化，不做填充与混网。
- 原链 BTC/ETH 的量子风险；01 不托管这些资产。

---

## 13. 参考实现

位置：`chain/`

- `src/crypto.mjs`：ML-DSA-65/87、SLH-DSA、ML-KEM-768、XChaCha20、bech32m、DAG-CBOR。
- `src/shamir.mjs`：GF(256) 分片。
- `src/events.mjs`：事件与区块签名。
- `src/schemas.mjs`：事件模板、字段校验与分区定义。
- `src/merkle.mjs`：分区锚定与收据批次用的 Merkle 树。
- `src/state.mjs`：注册、记录、心跳、继承、纪念、轮换、社交、合同、分区、节点状态机。
- `src/chain.mjs`：创世、出块、验证；执行体积与时间戳单调约束。
- `src/consensus.mjs`：轮次制两阶段 BFT 投票。
- `src/network.mjs`：TCP 验证者组网与视图切换。
- `src/checkpoint.mjs`：2/3+ 验证者签名检查点与归档校验。
- `src/registry.mjs`：节点角色、司法辖区分布与集中度策略。
- `src/death-oracle.mjs`：多司法辖区死亡证明见证与证明校验。
- `src/erasure.mjs`：纠删码分片与恢复。
- `src/por.mjs`：可检索性证明。
- `src/storage.mjs`：mTLS 存储节点、三副本、修复与轮换。
- `src/blobstore.mjs`：密文内容寻址存储。
- `src/cli.mjs`：创世、仪式与端到端演示。
- `test/`：52 项测试，覆盖链、共识、分区、存储、PoR、TLS、注册表与安全上限。

运行：

```bash
cd chain
npm test
npm run demo
```

---

## 14. 尚未实现（主网运行期继续完成）

1. BFT 共识已跨机器、跨地区验证：5 国 5 验证者，停 1 台仍出块，重启自动追块。
2. Arweave 生产接入、跨机器多节点存储集群与真实 PoR 部署（测试环境已实现存储、纠删码与 PoR 模块）。
3. 死亡证明 oracle 模块（多司法辖区独立见证 + 证据承诺）已实现；政府/公证机构接入与零知识证明未实现。
4. 移动端密钥分片与恢复 UI。
5. 双实现交叉验证、两轮独立审计、形式化验证。
6. 基金会、endowment 与法律架构。
7. 中国版持牌法币收款通道与链上资产模块物理隔离。

---

## 版本记录

- **v1.1（2026-11-29）**：更正 §4 创世结构示例——`chain_id` 由 `01-genesis-0` 改为 `01-mainnet-1`，`created_at` 改为 `1795935670`，constitution 改为创世宪法实际字段与哈希；补充主网实际值说明与版本记录。v1.0 正文与哈希不变。
- **v1.0（2026-11-29）**：创世锚定版，SHA-256 `9e167ef5a21de18188e6b753c13b21d665f91ae89e50447fd39329b44c70e2f5`，写入 `01-mainnet-1` 创世宪法与 Block 1。
