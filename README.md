# 01 NETWORK

Post-quantum, permanent-storage chain for inheritance, credentials and digital legacy.

> **Testnet only.** Tokens have no value. The chain may be reset at any time.
> Do not store real assets, real identity documents or production secrets on this testnet.

## Scope

This repository contains the **chain protocol only**: consensus, state machine,
post-quantum signatures (ML-DSA / SLH-DSA), storage, node registry, tests and
specification.

The commercial applications built on top of the chain (mobile app, vault service,
admin console) are **not** part of this repository and are not open source.

## Requirements

- Node.js 22 or newer
- npm 10 or newer

## Quick start

```bash
cd chain
npm install
npm test
```

Run a local single-node devnet:

```bash
cd chain
node src/cli.mjs --help
```

## Testnet

- Chain ID: `01-vault-devnet`
- Consensus and genesis rules: `chain/docs/01-chain-spec-v1.0.md`
- Whitepaper: `chain/docs/01-genesis-whitepaper-v1.0.zh.md`

## Security

- This code has not yet completed an independent external audit. Do not use it for mainnet funds.
- Report vulnerabilities privately to the maintainers; do not open a public exploit issue.

## License

MIT. See [LICENSE](LICENSE).
