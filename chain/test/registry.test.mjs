import test from 'node:test';
import assert from 'node:assert/strict';
import { createValidator } from '../src/identity.mjs';
import {
  createNodeDescriptor,
  verifyNodeDescriptor,
  NodeRegistry,
  DISTRIBUTION_POLICIES,
} from '../src/registry.mjs';

function descriptor(validator, jurisdiction, roles = ['validator'], metadata = {}) {
  return createNodeDescriptor({
    identity: validator,
    roles,
    endpoint: `https://${jurisdiction.toLowerCase()}.node.01.run`,
    jurisdiction,
    metadata,
  });
}

test('node descriptors are signed and tampering is rejected', () => {
  const validator = createValidator();
  const node = descriptor(validator, 'SG');
  assert.equal(verifyNodeDescriptor(node), true);
  assert.equal(
    verifyNodeDescriptor({ ...node, endpoint: 'https://evil.example' }),
    false,
  );
  assert.equal(verifyNodeDescriptor({ ...node, jurisdiction: 'singapore' }), false);
});

test('registry enforces three countries and one-third country cap', () => {
  const registry = new NodeRegistry();
  registry.add(descriptor(createValidator(), 'SG'));
  registry.add(descriptor(createValidator(), 'CH'));
  registry.add(descriptor(createValidator(), 'US'));
  registry.add(descriptor(createValidator(), 'JP'));

  const ok = registry.checkDistribution('validator');
  assert.equal(ok.ok, true);
  assert.equal(ok.total, 4);
  assert.deepEqual(ok.countries, ['CH', 'JP', 'SG', 'US']);

  const bad = new NodeRegistry();
  bad.add(descriptor(createValidator(), 'SG'));
  bad.add(descriptor(createValidator(), 'SG'));
  bad.add(descriptor(createValidator(), 'SG'));
  bad.add(descriptor(createValidator(), 'US'));
  const failed = bad.checkDistribution('validator');
  assert.equal(failed.ok, false);
  assert.match(failed.reason, /exceeds|countries/);
});

test('revoked nodes stop counting toward distribution', () => {
  const registry = new NodeRegistry();
  const nodes = [
    registry.add(descriptor(createValidator(), 'SG')),
    registry.add(descriptor(createValidator(), 'CH')),
    registry.add(descriptor(createValidator(), 'US')),
  ];
  assert.equal(registry.checkDistribution('validator').ok, true);
  registry.revoke(nodes[2].node_id, 'key compromise');
  const result = registry.checkDistribution('validator');
  assert.equal(result.ok, false);
  assert.match(result.reason, /countries/);
});

test('mainnet preset requires five countries with no country above 25%', () => {
  const registry = new NodeRegistry();
  for (const [country, count] of [['SG', 2], ['CH', 2], ['JP', 2], ['DE', 1], ['US', 1]]) {
    for (let i = 0; i < count; i += 1) registry.add(descriptor(createValidator(), country));
  }
  const pass = registry.checkDistribution('validator', DISTRIBUTION_POLICIES.mainnet);
  assert.equal(pass.ok, true);
  assert.equal(pass.maxShare, 0.25);
  assert.equal(pass.countries.length, 5);

  const concentrated = new NodeRegistry();
  for (const [country, count] of [['SG', 3], ['CH', 2], ['JP', 1], ['DE', 1], ['US', 1]]) {
    for (let i = 0; i < count; i += 1) concentrated.add(descriptor(createValidator(), country));
  }
  const fail = concentrated.checkDistribution('validator', DISTRIBUTION_POLICIES.mainnet);
  assert.equal(fail.ok, false);
  assert.match(fail.reason, /exceeds/);
});

test('provider and ASN concentration can be capped independently', () => {
  const registry = new NodeRegistry();
  for (let i = 0; i < 8; i += 1) {
    registry.add(descriptor(createValidator(), ['SG', 'CH', 'JP', 'DE'][i % 4], ['validator'], {
      provider: i < 4 ? 'AWS' : 'GCP',
      asn: i < 4 ? 'AS16509' : `AS${64500 + i}`,
    }));
  }
  const providerFail = registry.checkInfrastructure('validator', { maxProviderShare: 0.4 });
  assert.equal(providerFail.ok, false);
  assert.match(providerFail.reason, /AWS/);
  assert.equal(registry.checkInfrastructure('validator', { maxProviderShare: 0.5 }).ok, true);

  const asnFail = registry.checkInfrastructure('validator', { maxAsnShare: 0.4 });
  assert.equal(asnFail.ok, false);
  assert.match(asnFail.reason, /ASN/);
  assert.equal(registry.checkInfrastructure('validator', { maxAsnShare: 0.5 }).ok, true);
});
