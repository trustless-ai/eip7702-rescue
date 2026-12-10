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

Both happen atomically, in order, in the same block. **There is no window inside the transaction**
for the attacker to interleave — even if the key is still compromised. A funded **sponsor** pays
gas; the victim EOA needs no balance.

### Front-running the authorization: send it as a private bundle

The window is *before* the transaction. A 7702 authorization is signed for the EOA's current nonce.
Anyone holding the stolen key can send **any** transaction from the EOA first; that bumps the nonce,
the authorization becomes invalid and is skipped, the EOA stays delegated to the sweeper, and the
`rescue()` call reverts. The assets stay where they were. Reproduced on a local Prague chain
(Echo-Merlini/independent-runs, `runs/2026-12-09-eip7702-rescue-vs-8373`, scenario S5).

So a live rescue MUST be submitted privately, with revert protection, so it either lands as signed or
is not included at all, and it is never broadcast to the public mempool. `build_rescue_plan` emits
that route:

1. The victim signs the authorization for the EOA's **current** nonce (the sponsor sends the
   transaction, so it is not nonce + 1).
2. The sponsor builds and signs the type-4 transaction **offline** (`cast mktx` with explicit nonce,
   chain id, gas limit and fees), so no RPC sees the authorization before it is submitted. Gas is
   checked on a fork (`simulate_rescue`), not estimated against a public RPC.
3. Immediately before submitting, check that the EOA nonce still equals the authorization nonce. If
   it moved, the authorization is void: re-sign for the new nonce and rebuild, keeping the same
   sponsor nonce so only one version can ever land.
4. Submit through a private route that drops reverting transactions: Flashbots Protect
   (`rpc.flashbots.net`, `rpc-sepolia.flashbots.net`) by default, or a Flashbots bundle
   (`eth_sendBundle`, one transaction, no `revertingTxHashes`, a target block). On other chains the
   caller must name a route; the plan never falls back to a public RPC.

The plan steps were run against a local Prague chain with the stolen key front-running: the nonce
check reports the stale authorization, the re-signed transaction lands, and the stale one, if sent
anyway, reverts and saves nothing (Echo-Merlini/independent-runs,
`runs/2026-12-10-eip7702-rescue-private-route`). The relay's own privacy and revert-dropping can't
be exercised offline and are not covered by that run.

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

### Rescuing an agent identity (ERC-8004 / ERC-8373)

When a rescued token is an agent identity, moving it to `SAFE` is a transfer of the identity, and
two things follow under ERC-8373's transfer rules (ethereum/ERCs #2338 and draft #2339, not yet merged):

- **Rebind after the rescue.** A transfer ends the old binding's authority (ERC-8547). `SAFE` has to
  anchor its own binding, and how a new owner's binding is admitted is still open in those PRs.
- **The stolen key can kill the identity before the rescue lands.** If the attacker anchors a
  `terminal_owner` record from the EOA before the rescue transaction (same block is enough), it is
  authored by the owner at that position. `terminal_owner` is absolute, so no successor binding is
  ever admitted for `SAFE`: the tokens are saved, the agent identity is not. Anchoring
  `terminal_incident` defensively does not help a single owner either, because only a fleet recovery
  authority can lift it. A `terminal_owner` anchored *after* the rescue is refuted and has no
  effect. (Same run, scenarios S2–S4. The S2/S4 results assume the candidate signer rule "entitled if
  anchored by the owner before the transfer"; which key authenticates a terminal record is still
  open in #2339.)

For an identity, the rescue is a race against the stolen key on both the assets and the identity.
Submit privately (above), and treat the identity as possibly lost if the attacker acts first.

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

### `build_rescue_plan(eoa, safe, wrap, ids[], sponsor?, rpc?, privateRpc?, …)`
Returns the private-route sequence from §2 with concrete CLI: deploy the delegate → sign the
authorization for the current EOA nonce → build the type-4 transaction offline → nonce check →
private submission → confirm or retry → (optional) clear the delegation. With `rpc` it reads the chain
id, both nonces and the base fee (read-only) and predicts the delegate's address; `chainId`,
`eoaNonce`, `sponsorNonce`, `gasLimit`, `maxFeeGwei` and `tipGwei` can be given instead.
**Plan only**; nothing is signed or broadcast.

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
