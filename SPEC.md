# eip7702-rescue — forensic MCP spec

*A key-free forensic tool for diagnosing and recovering assets from EIP-7702-compromised
wallets, with a hardened atomic-rescue delegate. Validated against a real mainnet incident
(see [CASE.md](./CASE.md)).*

License: CC0-1.0 · Status: reference implementation, v0.1.0

---

## 1. The threat

EIP-7702 lets an EOA install delegated code by signing a type-3 authorization. An attacker who
obtains a victim's key (or a signed authorization) can delegate the EOA to a **sweeper**: a
contract that drains any value the moment it arrives. The compromised address becomes a tar pit —
you cannot safely fund it to pay for its own recovery, because the funding is swept synchronously
in the same transaction. The EOA's code reads `0xef0100<delegate>`; assets it already holds (NFTs,
tokens) sit hostage.

## 2. The mechanism — atomic single-tx rescue

The fix exploits 7702's own ordering. In a **sponsored type-4 transaction**, the authorization list
is processed *before* the call. So one transaction can:

1. carry a fresh 7702 authorization re-delegating the EOA to `RescueDelegate` (replacing the sweeper), and
2. call `rescue(wrap, ids)` on the EOA — which, executing in the EOA's context (`address(this) == EOA`),
   transfers the EOA's own tokens out.

Both happen atomically, in order, in the same block. **There is no window** for the attacker to
interleave — even if the key is still compromised. A funded **sponsor** pays gas; the victim EOA
needs no balance.

### Hardened delegate (`contracts/RescueDelegate.sol`)

```solidity
address public immutable SAFE;             // fixed at deploy
function rescue(address wrap, uint256[] calldata ids) external {
    for (uint i; i < ids.length; ++i) IERC721(wrap).transferFrom(address(this), SAFE, ids[i]);
}
```

The destination is **immutable**. `rescue()` is public and stays callable while the EOA remains
delegated, but a caller can never redirect assets — they can only ever land at `SAFE`. This removes
the "anyone can drain while delegated" exposure of an open-destination delegate, so the EOA is safe
to leave delegated; clearing the delegation afterwards becomes optional hygiene, not a security
requirement. *(This hardening came directly from the live incident, where an open-destination
delegate forced a follow-up cleanup tx — see CASE.md.)*

## 3. Safety model — the MCP is key-free

The forensic surface holds **no private keys and broadcasts nothing**:

| tool | network effect | keys |
|---|---|---|
| `diagnose_7702` | read-only `eth_getCode` | none |
| `scan_nfts` | read-only `balanceOf`/`ownerOf` | none |
| `simulate_rescue` | throwaway local anvil fork + cheatcodes | none |
| `build_rescue_plan` | none (returns calldata/plan text) | none |

`simulate_rescue` proves recoverability for **any** victim address without that victim's key — it
sets the delegation with `anvil_setCode` and impersonates the EOA on a fork. Execution of the real
rescue is a **separate, deliberate human step** using the victim EOA key (to sign the auth) and a
sponsor key, performed outside this server. The agent can plan and prove a rescue; a human fires it.

## 4. Tool reference

### `diagnose_7702(address, rpc?)`
Returns `{ delegated, delegate?, delegateCodeSize?, classification, note }`. `classification` ∈
`clean | contract | "DELEGATED — review delegate target"`.

### `scan_nfts(address, contract, fromId?, toId?, rpc?)`
Returns `{ balance, owned[] }`. With a range, enumerates owned ids via `ownerOf`; without, returns
balance only (pair with an indexer/OpenSea for unbounded discovery).

### `simulate_rescue(eoa, safe, wrap, ids[], rpc?)`
Forks mainnet, deploys the hardened delegate to `safe`, simulates the EOA delegated to it, executes
`rescue`, and asserts every id moves `eoa → safe`. Returns per-id `{ before, after, ok }` and overall `ok`.

### `build_rescue_plan(eoa, safe, wrap, ids[], sponsor?)`
Returns the deploy → sign-auth → atomic-type-4 → (optional clear) sequence with concrete CLI and the
`rescue` calldata. **Plan only**; nothing is signed or broadcast.

## 5. Composition with the recovery-standards family

A rescue is a *job*, and it slots into the existing layers by reference:

- **Commitment / receipt (OCP/8281 → recovery escrow):** the rescue's observed `asset_set` and outcome
  hash to an `artifact_hash`; the escrow releases on `valid ∧ match ∧ on-chain delivery`, not on a claim.
- **Contestability (scope-contestation):** the declared `asset_set` is committed as a scope bound to that
  same `artifact_hash`; anyone can nominate a *missed* asset (sorted-Merkle non-inclusion), so "did the
  rescue get everything?" is an on-chain, recomputable, permissionless question.

The forensic MCP is the **observation + action** front-end; the escrow proves faithfulness and the
contestation axis proves completeness. No new trusted party at any layer.

## 6. Run

```bash
node mcp/server.mjs           # stdio MCP server
forge build                   # compile the delegate
```

Register as an MCP server (stdio) in any MCP client; point agents at `diagnose_7702` / `scan_nfts` /
`simulate_rescue` / `build_rescue_plan`. `RESCUE_RPC` overrides the default mainnet RPC.
