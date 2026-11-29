# 01-mainnet-1 genesis archive

Frozen genesis and first block of the 01 mainnet. All values below are the ones
loaded by every validator; a node refuses to start if `genesis.json` does not
hash to `genesis.hash`.

| Item | Value |
| --- | --- |
| Chain ID | `01-mainnet-1` |
| Created (UTC) | 2026-11-29T07:01:10Z |
| Genesis hash | `09d089c5b52a4c76c27675915d1414ad6d16d9a8f8c3f7207edf4e5adcfac4dc` |
| Block 1 hash | `5f52f380164e06feed687f472993c895f684a59442000ec04039d63340ce6491` |
| Block 1 time (UTC) | 2026-11-29T07:12:25Z |
| Consensus | BFT, 5 validators, quorum 4 |
| Whitepaper SHA-256 | `031f8d4683511720bd75f79e8735b60c99e960042749596d867d0c5d437ada20` |
| Paper SHA-256 | `9e167ef5a21de18188e6b753c13b21d665f91ae89e50447fd39329b44c70e2f5` |

Files:

- `genesis.json` — the complete genesis record (public keys only).
- `genesis.hash` — SHA3-256 over the genesis body without the `hash` field.
- `block-1.json` — first block: `identity.register`, `namespace.create`,
  `work.publish` (medium `paper`, content hash `9e167ef5…e2f5`).
- `block-1.hash` — SHA3-256 over the block object.
- `validators.json` — the five validator addresses and public keys.
- `documents.json` — hashes embedded in the genesis constitution.

Verify from the repository root (`chain/` in this repo):

```sh
cd chain
node -e '
const fs = require("node:fs");
import("./src/crypto.mjs").then(async ({ hashHex }) => {
  const { blockHash } = await import("./src/events.mjs");
  const g = JSON.parse(fs.readFileSync("genesis/01-mainnet-1/genesis.json", "utf8"));
  const { hash, ...body } = g;
  console.log("genesis", hashHex(body) === hash ? "OK" : "MISMATCH");
  const b = JSON.parse(fs.readFileSync("genesis/01-mainnet-1/block-1.json", "utf8"));
  console.log("block1", blockHash(b) === fs.readFileSync("genesis/01-mainnet-1/block-1.hash", "utf8").trim() ? "OK" : "MISMATCH");
});
'
```

The constitution inside the genesis record fixes `no_admin_keys`,
`no_protocol_upgrade`, `no_native_token` and `no_gas`. There is no key that can
change the rules of this chain.
