// 01 Chain v1 事件类型与模板注册表。
// 规则：链只校验结构，不解析业务含义；事件类型必须显式注册（events.mjs 的 EVENT_TYPES），
// 未注册类型在创建/应用阶段整块拒绝，扩展层只能新增、不能改写既有语义。
export const SCHEMA_VERSION = 1;

export const NAMESPACE_KINDS = ['personal', 'creator', 'organization', 'project', 'public'];

const HASH_RE = /^[0-9a-f]{64}$/;

const TEXT = (max, required = true) => ({ type: 'string', max, required });
const HASH = (required = true) => ({ type: 'hash', required });
const INT = (required = false) => ({ type: 'integer', required });
const LIST = (of, max, required = false) => ({ type: 'array', of, max, required });

// 事件模板：namespace 是事件应归属的分区类型；any 表示由调用方指定或默认个人分区。
export const EVENT_SCHEMAS = {
  'namespace.create': {
    namespace: 'any',
    version: 1,
    fields: {
      kind: { type: 'enum', values: NAMESPACE_KINDS, required: true },
      name: TEXT(64),
    },
  },
  'namespace.anchor': {
    namespace: 'any',
    version: 1,
    fields: {
      namespace: TEXT(80, false),
      root: HASH(),
      leaves: { type: 'array', of: 'hash', min: 1, max: 512, required: true },
      from_height: INT(true),
      to_height: INT(true),
      count: INT(true),
    },
  },
  // 高速通道收据批量锚定：链上只存 Merkle 根与数量，单次可覆盖大量调用。
  'stream.anchor': {
    namespace: 'any',
    version: 1,
    fields: {
      batch_id: TEXT(80),
      root: HASH(),
      count: INT(true),
      from_seq: INT(true),
      to_seq: INT(true),
      tenant_count: INT(false),
    },
  },
  'will.publish': {
    namespace: 'personal',
    version: 1,
    fields: {
      namespace: TEXT(80, false),
      content_hash: HASH(),
      title: TEXT(120),
      heirs: LIST('identity', 32),
      note: TEXT(2000, false),
    },
    template: {
      label: '遗嘱',
      title: '我的遗嘱',
      body: '本人自愿订立遗嘱，内容如下：\n\n第一条 继承人与分配：\n第二条 重要账户与资产线索：\n第三条 身后事务安排：\n\n说明：正文加密保存，链上只留哈希与签名。',
    },
  },
  'announcement.publish': {
    namespace: 'organization',
    version: 1,
    fields: {
      namespace: TEXT(80, false),
      content_hash: HASH(),
      title: TEXT(160),
      category: { type: 'enum', values: ['film', 'release', 'event', 'notice'], required: true },
      effective_at: INT(),
      summary: TEXT(500, false),
      org_id: TEXT(80, false),
      visibility: { type: 'enum', values: ['private', 'public'], required: false },
    },
    template: {
      label: '机构公告',
      title: '项目上线公告',
      body: '发布机构：\n公告主题：\n生效时间：\n公告正文：\n\n本公告由机构身份签名并永久上链。',
    },
  },
  'work.publish': {
    namespace: 'creator',
    version: 1,
    fields: {
      namespace: TEXT(80, false),
      content_hash: HASH(),
      title: TEXT(160),
      medium: {
        type: 'enum',
        values: ['paper', 'book', 'art', 'video', 'photo', 'music', 'code', 'other'],
        required: true,
      },
      created_at: INT(),
      license: TEXT(64, false),
      summary: TEXT(500, false),
      visibility: { type: 'enum', values: ['private', 'public'], required: false },
    },
    template: {
      label: '作品存证',
      title: '作品名称',
      body: '作品类型：\n创作时间：\n作者署名：\n作品说明：\n\n提交后生成唯一链上凭证，可用于证明在先创作。',
    },
  },
  'ip.claim': {
    namespace: 'organization',
    version: 1,
    fields: {
      namespace: TEXT(80, false),
      content_hash: HASH(),
      title: TEXT(160),
      kind: {
        type: 'enum',
        values: ['patent', 'trademark', 'copyright', 'contract', 'trade_secret', 'other'],
        required: true,
      },
      jurisdiction: TEXT(64, false),
      registration_no: TEXT(64, false),
      claimed_at: INT(),
    },
    template: {
      label: '知识产权',
      title: '权利登记',
      body: '权利类型：\n权利名称：\n登记号：\n法域：\n权利范围说明：\n\n链上记录作为在先使用与创作证据，不替代官方注册。',
    },
  },
  'contract.sign': {
    namespace: 'any',
    version: 1,
    fields: {
      namespace: TEXT(80, false),
      contract_hash: HASH(),
      title: TEXT(160),
      parties: LIST('identity', 32),
      effective_at: INT(),
      terms_hash: HASH(false),
      milestones: INT(false),
      category: { type: 'enum', values: ['p2p', 'b2c', 'b2b'], required: false },
      org_id: TEXT(80, false),
      amends_hash: HASH(false),
    },
    template: {
      label: '合同签署',
      title: '合同签署记录',
      body: '合同名称：\n合同各方：\n生效时间：\n关键条款：\n\n各方分别签名后，合同哈希与签署时间永久上链。',
    },
  },
  'contract.fulfill': {
    namespace: 'any',
    version: 1,
    fields: {
      contract_hash: HASH(),
      milestone: INT(),
      evidence_hash: HASH(false),
      note: TEXT(300, false),
    },
    template: null,
  },
  'contract.accept': {
    namespace: 'any',
    version: 1,
    fields: {
      contract_hash: HASH(),
      milestone: INT(),
      accepted: { type: 'boolean', required: true },
      note: TEXT(300, false),
    },
    template: null,
  },
  'social.friend': {
    namespace: 'any',
    version: 1,
    fields: {
      peer: { type: 'identity', required: true },
      note: TEXT(120, false),
    },
    template: null,
  },
  'social.block': {
    namespace: 'any',
    version: 1,
    fields: {
      peer: { type: 'identity', required: true },
      blocked: { type: 'boolean', required: true },
      reason: TEXT(120, false),
    },
    template: null,
  },
  'social.group': {
    namespace: 'any',
    version: 1,
    fields: {
      group_id: TEXT(64),
      name: TEXT(64),
      kind: { type: 'enum', values: ['family', 'group'], required: true },
    },
    template: null,
  },
  'social.follow': {
    namespace: 'any',
    version: 1,
    fields: {
      peer: { type: 'identity', required: true },
      following: { type: 'boolean', required: true },
    },
    template: null,
  },
};

export const DOC_EVENT_TYPES = new Set([
  'will.publish',
  'announcement.publish',
  'work.publish',
  'ip.claim',
  'contract.sign',
  'contract.fulfill',
  'contract.accept',
]);

function fail(msg) {
  throw new Error(msg);
}

function checkField(type, name, def, value) {
  if (value === undefined || value === null) {
    if (def.required) fail(`${type}.${name} is required`);
    return undefined;
  }
  if (def.type === 'string') {
    if (typeof value !== 'string') fail(`${type}.${name} must be a string`);
    const trimmed = value.trim();
    if (trimmed.length === 0 && def.required) fail(`${type}.${name} must not be empty`);
    if (trimmed.length > def.max) fail(`${type}.${name} exceeds ${def.max} characters`);
    return trimmed;
  }
  if (def.type === 'hash') {
    if (typeof value !== 'string' || !HASH_RE.test(value)) fail(`${type}.${name} must be a 64-char hash`);
    return value;
  }
  if (def.type === 'integer') {
    if (!Number.isInteger(value) || value < 0) fail(`${type}.${name} must be a non-negative integer`);
    return value;
  }
  if (def.type === 'enum') {
    if (!def.values.includes(value)) fail(`${type}.${name} is invalid`);
    return value;
  }
  if (def.type === 'boolean') {
    if (typeof value !== 'boolean') fail(`${type}.${name} must be boolean`);
    return value;
  }

  if (def.type === 'array') {
    if (!Array.isArray(value)) fail(`${type}.${name} must be an array`);
    if (def.min !== undefined && value.length < def.min) fail(`${type}.${name} needs at least ${def.min} items`);
    if (value.length > def.max) fail(`${type}.${name} has too many items`);
    if (def.of === 'hash') {
      return value.map((item) => {
        if (typeof item !== 'string' || !HASH_RE.test(item)) fail(`${type}.${name} contains an invalid hash`);
        return item;
      });
    }
    if (def.of === 'identity') {
      return value.map((item) => {
        if (typeof item !== 'string' || !/^01id1[0-9a-z]+$/.test(item)) {
          fail(`${type}.${name} contains an invalid 01 ID`);
        }
        return item;
      });
    }
    return value;
  }
  return value;
}

// 校验并归一化事件 payload。未注册的事件类型不做业务校验，但状态机在应用阶段会整块拒绝。
export function validateEventPayload(type, payload) {
  const schema = EVENT_SCHEMAS[type];
  if (!schema) return payload ?? {};
  if (!payload || typeof payload !== 'object') fail(`${type} payload is required`);
  const normalized = { ...payload };
  for (const [name, def] of Object.entries(schema.fields)) {
    const value = checkField(type, name, def, payload[name]);
    if (value === undefined) delete normalized[name];
    else normalized[name] = value;
  }
  return normalized;
}

export function schemaFor(type) {
  return EVENT_SCHEMAS[type] ?? null;
}

export function eventCatalog() {
  return Object.entries(EVENT_SCHEMAS).map(([type, schema]) => ({
    type,
    namespace: schema.namespace,
    version: schema.version,
    fields: schema.fields,
    template: schema.template ?? null,
  }));
}
