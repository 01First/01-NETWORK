# 01 NETWORK

Post-quantum, permanent-storage chain for inheritance, credentials and digital legacy.

> **Mainnet is live.** `01-mainnet-1` was created on 2026-11-29 with five validators
> in five countries and quorum 4. There is no native token and no gas. The code has
> not yet been independently audited — read the security notes below before relying on it.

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

## Mainnet

- Chain ID: `01-mainnet-1`
- Genesis hash: `09d089c5b52a4c76c27675915d1414ad6d16d9a8f8c3f7207edf4e5adcfac4dc`
- Genesis record and block 1: `chain/genesis/01-mainnet-1/`
- Consensus and genesis rules: `chain/docs/01-chain-spec-v1.0.md`
- Whitepaper: [10.5281/zenodo.24671169](https://doi.org/10.5281/zenodo.24671169) (`chain/docs/01-genesis-whitepaper-v1.0.zh.md`)

## Papers

Published on Zenodo under CC BY 4.0:

- **01 Genesis Whitepaper v1.0** — *A Post-Quantum Identity and Permanent Record Network*. DOI: [10.5281/zenodo.24671169](https://doi.org/10.5281/zenodo.24671169)
- **01 Chain Protocol Specification v1.1** — DOI: [10.5281/zenodo.24672077](https://doi.org/10.5281/zenodo.24672077)

Papers, PDF hashes and verification details: https://www.01.run/paper/

## Security

- This code has not yet completed an independent external audit.
- The chain carries no native token and no gas market, so there are no funds to custody on it.
- Report vulnerabilities privately to the maintainers; do not open a public exploit issue.

## License

MIT. See [LICENSE](LICENSE).
