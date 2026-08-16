# CASE — real EIP-7702 Pixel Goblins rescue (mainnet, 2026-06-23)

The worked example this tool was built from: a genuinely compromised wallet, 11 NFTs recovered to
cold storage, end-to-end on Ethereum mainnet, for ~12 cents.

## The incident
- **Compromised EOA:** `0xbC5167F9d8E0391d20B3e06c3cfd77398154EAd9` — a throwaway wallet, compromised via
  EIP-7702 (key/auth leaked). Delegated to a **sweeper** at `0x3ae1…` that drains incoming ETH on receipt.
- **Hostage assets:** 11 Pixel Goblins (wrapped ERC-721 `0x6559807FfD23965d3aF54ee454bC69F113Ed06Ef`):
  `#553`, `#556`–`#565`.
- **Constraint:** the EOA cannot be funded to pay for its own recovery — funding is swept synchronously.

## Method
1. **Diagnosed** the delegation (`0xef0100…3ae1…`, 7.5 KB sweeper) and **scanned** holdings (11 goblins).
2. **Simulated** the full clear-and-rescue on a mainnet fork until assets provably landed at a clean
   destination — *before* any real transaction.
3. **Executed** as a sponsored atomic type-4 transaction (sponsor = a separate funded address;
   destination = a brand-new cold **Ledger** `0x5e6083a778bC76aF37b48F59a9401a275871FC3e`).

## On-chain record (mainnet)
| step | tx | block |
|---|---|---|
| deploy **first-generation delegate** `0xE4De38fB…3073` — open destination, *not* the hardened `RescueDelegate` shipped in this repo (see below) | (creation) | — |
| atomic rescue `#553` + `#556` → Ledger | `0x187a592a329b46a6e29ca488a0a25b5259257dd92d37f3297ba669073dbfaadd` | 25386505 |
| sweep `#557`–`#565` → Ledger | `0x35641d7d9a836176e048a5dd9a95d03a29754d81fa387924b20418db02e75e0b` | 25386554 |
| clear delegation → `0x0` | `0x941bf7a9a487d3cb46cba10e3a9ba04c64b6e347498a831bc7f62abe2b6c558d` | 25386555 |

**End state:** Ledger holds 11, EOA holds 0 and has no delegation (`eth_getCode == 0x`). Total cost
~0.00004 ETH (~12¢) at ~0.09 gwei.

## What the incident taught the tool
The first delegate deployed had an **open destination** (`rescue(wrap, dest, ids)`). Because the
delegation persists across transactions and `rescue` is public, this left the *remaining* goblins
callable-out by anyone until a third tx cleared the delegation. The shipped `RescueDelegate`
**fixes the destination at deploy** (immutable `SAFE`) — so it is safe to leave delegated and the
cleanup tx becomes optional. The lesson is encoded in the contract, not just the writeup.
