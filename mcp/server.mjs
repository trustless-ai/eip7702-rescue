#!/usr/bin/env node
// eip7702-rescue — forensic MCP server (zero-dependency, stdio JSON-RPC 2.0)
//
// SAFETY MODEL: this server is KEY-FREE. Every tool is read-only or runs against a
// throwaway local mainnet fork. No tool broadcasts a transaction or touches a private
// key. `build_rescue_plan` only RETURNS the transaction plan — signing + broadcasting
// the real rescue is a deliberate, separate human step, by design.
//
// Tools:
//   diagnose_7702     — is an address delegated (EIP-7702)? to what? read-only
//   scan_nfts         — which token ids of a collection does an address still hold? read-only
//   simulate_rescue   — prove on a fork that ids land at SAFE via the atomic 7702 rescue
//                       (uses anvil cheatcodes — needs NO victim private key)
//   build_rescue_plan — emit the exact private-submission steps for the real run (no broadcast)

import { execFileSync, spawn } from "node:child_process";
import { homedir } from "node:os";

const DEFAULT_RPC = process.env.RESCUE_RPC || "https://ethereum-rpc.publicnode.com";
const ANVIL_KEY0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const PATH = `${process.env.PATH}:${homedir()}/.foundry/bin`;
const ENV = { ...process.env, PATH };
const ROOT = new URL("..", import.meta.url).pathname; // repo root (foundry project)

const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const sh = (bin, args, opts = {}) =>
  execFileSync(bin, args, { encoding: "utf8", env: ENV, timeout: 120000, ...opts }).trim();

// ---------- tools ----------
function diagnose_7702({ address, rpc = DEFAULT_RPC }) {
  const code = sh("cast", ["code", address, "--rpc-url", rpc]).toLowerCase();
  if (code === "0x" || code === "")
    return { address, delegated: false, classification: "clean", note: "no code / no 7702 delegation" };
  if (code.startsWith("0xef0100")) {
    const delegate = "0x" + code.slice(8, 48);
    const delCode = sh("cast", ["code", delegate, "--rpc-url", rpc]).toLowerCase();
    return {
      address, delegated: true, delegate,
      delegateCodeSize: (delCode.length - 2) / 2,
      classification: "DELEGATED — review delegate target",
      note: "Address has an active EIP-7702 delegation. If the delegate is a sweeper, " +
            "incoming value is at risk. Run simulate_rescue to confirm recoverability.",
    };
  }
  return { address, delegated: false, classification: "contract", note: "has bytecode but not a 7702 delegation" };
}

function scan_nfts({ address, contract, fromId, toId, rpc = DEFAULT_RPC }) {
  const bal = sh("cast", ["call", contract, "balanceOf(address)(uint256)", address, "--rpc-url", rpc]);
  const owned = [];
  if (fromId !== undefined && toId !== undefined) {
    const a = address.toLowerCase();
    for (let id = Number(fromId); id <= Number(toId); id++) {
      try {
        const o = sh("cast", ["call", contract, "ownerOf(uint256)(address)", String(id), "--rpc-url", rpc]).toLowerCase();
        if (o === a) owned.push(id);
      } catch { /* not minted / not owned */ }
    }
  }
  return { address, contract, balance: bal.split(" ")[0], scannedRange: fromId !== undefined ? [fromId, toId] : null, owned };
}

function simulate_rescue({ eoa, safe, wrap, ids, rpc = DEFAULT_RPC }) {
  const port = 8600 + Math.floor(Math.random() * 300);
  const fork = `http://127.0.0.1:${port}`;
  const anvil = spawn("anvil", ["--fork-url", rpc, "--port", String(port), "--silent"], { env: ENV });
  try {
    let up = false;
    for (let i = 0; i < 40; i++) { try { sh("cast", ["block-number", "--rpc-url", fork]); up = true; break; } catch { sleep(400); } }
    if (!up) throw new Error("anvil fork did not start");

    const rd = sh("forge", ["create", "contracts/RescueDelegate.sol:RescueDelegate",
      "--rpc-url", fork, "--private-key", ANVIL_KEY0, "--broadcast", "--constructor-args", safe], { cwd: ROOT })
      .split("\n").find((l) => /Deployed to:/i.test(l)).split(/\s+/).pop();

    // simulate the EOA being delegated to our RescueDelegate — no victim key needed
    sh("cast", ["rpc", "anvil_setCode", eoa, "0xef0100" + rd.slice(2), "--rpc-url", fork]);
    sh("cast", ["rpc", "anvil_setBalance", eoa, "0xDE0B6B3A7640000", "--rpc-url", fork]);
    sh("cast", ["rpc", "anvil_impersonateAccount", eoa, "--rpc-url", fork]);

    const before = ids.map((id) => sh("cast", ["call", wrap, "ownerOf(uint256)(address)", String(id), "--rpc-url", fork]).toLowerCase());
    sh("cast", ["send", eoa, "rescue(address,uint256[])", wrap, `[${ids.join(",")}]`, "--from", eoa, "--unlocked", "--rpc-url", fork]);
    const after = ids.map((id) => sh("cast", ["call", wrap, "ownerOf(uint256)(address)", String(id), "--rpc-url", fork]).toLowerCase());

    const s = safe.toLowerCase();
    const landed = after.map((o, i) => ({ id: ids[i], before: before[i], after: o, ok: o === s }));
    return { ok: landed.every((x) => x.ok), rescueDelegate: rd, safe, fork: "ephemeral", results: landed,
      note: "Simulated on a throwaway mainnet fork via anvil cheatcodes — NO victim private key used." };
  } finally {
    anvil.kill("SIGKILL");
  }
}

// Private submission routes with revert protection: a transaction that would revert is not included.
// Only chains listed here get a default; anywhere else the caller must name a private route.
const PRIVATE_RPC = { 1: "https://rpc.flashbots.net", 11155111: "https://rpc-sepolia.flashbots.net" };
const GWEI = 1_000_000_000n;

// The front-running window is BEFORE the rescue transaction (SPEC.md §2): the authorization is signed
// for the EOA's current nonce, so any transaction from the stolen key bumps the nonce and voids it.
// So the plan never broadcasts publicly: the sponsor builds the signed type-4 transaction OFFLINE
// (explicit nonce, gas and fees, so no RPC ever sees the authorization before it is submitted), checks
// the EOA nonce, then submits through a private route that drops reverting transactions.
function build_rescue_plan({ eoa, safe, wrap, ids, sponsor = "<SPONSOR_ADDRESS>", rpc, privateRpc,
                             chainId, eoaNonce, sponsorNonce, gasLimit, maxFeeGwei, tipGwei = 2 }) {
  if (!Array.isArray(ids) || ids.length === 0) throw new Error("ids must be a non-empty array of token ids");
  const idList = `[${ids.join(",")}]`;
  const rescueCalldata = sh("cast", ["calldata", "rescue(address,uint256[])", wrap, idList]);
  const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(String(a));

  // Read-only lookups (optional): chain id, both nonces, base fee. Nothing here is secret.
  const read = {};
  if (rpc) {
    if (chainId === undefined) chainId = Number(sh("cast", ["chain-id", "--rpc-url", rpc]));
    if (eoaNonce === undefined) eoaNonce = Number(sh("cast", ["nonce", eoa, "--rpc-url", rpc]));
    if (sponsorNonce === undefined && isAddr(sponsor)) sponsorNonce = Number(sh("cast", ["nonce", sponsor, "--rpc-url", rpc]));
    if (maxFeeGwei === undefined) {
      const base = BigInt(sh("cast", ["base-fee", "--rpc-url", rpc]));
      maxFeeGwei = Number((2n * base + BigInt(tipGwei) * GWEI + GWEI - 1n) / GWEI);   // 2x base + tip, rounded up
      read.baseFeeWei = base.toString();
    }
    read.rpc = rpc; read.note = "read-only lookups; re-read the EOA nonce immediately before submitting (step 4)";
  }
  const known = (v) => v !== undefined && v !== null;
  const CID = known(chainId) ? String(chainId) : "<CHAIN_ID>";
  const EN = known(eoaNonce) ? String(eoaNonce) : "<EOA_NONCE>";
  // the delegate deploy is the sponsor's next transaction, so its address is known before it is mined
  const deployNonce = known(sponsorNonce) ? Number(sponsorNonce) : null;
  const RD = deployNonce !== null && isAddr(sponsor)
    ? sh("cast", ["compute-address", sponsor, "--nonce", String(deployNonce)]).split(/\s+/).pop()
    : "<RESCUE_DELEGATE>";
  const SN = deployNonce !== null ? String(deployNonce + 1) : "<SPONSOR_NONCE_AFTER_DEPLOY>";
  const G = String(gasLimit ?? 100000 + 60000 * ids.length);
  const MAXFEE = known(maxFeeGwei) ? `${maxFeeGwei}gwei` : "<MAX_FEE>gwei";
  const TIP = `${tipGwei}gwei`;
  const PRIV = privateRpc ?? PRIVATE_RPC[chainId] ?? "<PRIVATE_RPC>";
  const READ = rpc ?? "<READ_RPC>";

  return {
    WARNING: "PLAN ONLY. Nothing is signed or broadcast by this tool. The real rescue needs the victim EOA key " +
             "(to sign the 7702 authorization) and a funded sponsor key, used by a person, deliberately. " +
             "NEVER send the rescue transaction to a public RPC or mempool: anyone holding the stolen key can " +
             "void it by sending any transaction from the EOA first (SPEC.md §2, scenario S5).",
    parameters: { eoa, safe, wrap, ids, sponsor, chainId: CID, authNonce: EN, rescueDelegate: RD,
                  rescueTxSponsorNonce: SN, gasLimit: G, maxFee: MAXFEE, tip: TIP, privateRpc: PRIV, ...(rpc ? { read } : {}) },
    steps: [
      { n: 1, action: "deploy RescueDelegate (immutable destination = safe)", from: sponsor,
        // --constructor-args takes every argument after it, so it must come last
        cli: `forge create contracts/RescueDelegate.sol:RescueDelegate --private-key <SPONSOR_KEY> --rpc-url ${READ} --broadcast` +
             (deployNonce !== null ? ` --nonce ${deployNonce}` : "") + ` --constructor-args ${safe}`,
        expect: RD.startsWith("<") ? "note the deployed address: it is <RESCUE_DELEGATE> below" : `deployed to ${RD} (sponsor nonce ${deployNonce})`,
        note: "safe to send publicly: the delegate can only ever move assets to `safe`, and deploying it does not touch the EOA. " +
              "It does show intent; if that matters, deploy from a fresh sponsor address." },
      { n: 2, action: "victim signs the 7702 authorization for the EOA's CURRENT nonce", authority: eoa,
        cli: `cast wallet sign-auth ${RD} --nonce ${EN} --chain ${CID} --private-key <EOA_KEY>`,
        output: "<AUTH>",
        note: "the sponsor sends the transaction, so the authorization nonce is the EOA's current nonce (not +1)" },
      { n: 3, action: "sponsor builds and signs the type-4 rescue transaction OFFLINE (not sent)", from: sponsor, to: eoa,
        cli: `cast mktx ${eoa} "rescue(address,uint256[])" ${wrap} "${idList}" --auth <AUTH> --nonce ${SN} --chain ${CID} ` +
             `--gas-limit ${G} --gas-price ${MAXFEE} --priority-gas-price ${TIP} --private-key <SPONSOR_KEY>`,
        output: "<RAW_TX>", txHash: "cast keccak <RAW_TX>", rescueCalldata,
        note: "nonce, gas and fees are explicit so no RPC sees the authorization before it is submitted. " +
              "Check the gas limit on a fork first (simulate_rescue), not by estimating against a public RPC." },
      { n: 4, action: "immediately before submitting: is the authorization still valid?",
        cli: `[ "$(cast nonce ${eoa} --rpc-url ${READ})" = "${EN}" ] && echo FRESH || echo STALE`,
        expect: "FRESH",
        note: "STALE means a transaction from the stolen key bumped the EOA nonce, so the authorization is void and the " +
              "rescue would revert. Go back to step 2 with the new nonce and rebuild step 3 (same sponsor nonce)." },
      { n: 5, action: "submit PRIVATELY, with revert protection",
        cli: `cast publish <RAW_TX> --rpc-url ${PRIV}`,
        note: PRIV.startsWith("<")
          ? "no default private route is known for this chain: name one (privateRpc) that keeps the transaction out of the public " +
            "mempool and drops it if it would revert. Do not fall back to a public RPC."
          : "this route keeps the transaction out of the public mempool and does not include it if it would revert. " +
            "A Flashbots bundle (eth_sendBundle, one transaction, no revertingTxHashes, a target block) is the equivalent advanced route." },
      { n: 6, action: "confirm, or retry",
        cli: `cast receipt $(cast keccak <RAW_TX>) --rpc-url ${READ} && ` +
             ids.map((id) => `cast call ${wrap} "ownerOf(uint256)(address)" ${id} --rpc-url ${READ}`).join(" && "),
        expect: `status 1, and every id owned by ${safe}`,
        note: "not included after a few blocks: run step 4 again. STALE: steps 2-3 again with the new nonce. FRESH: rebuild step 3 " +
              "with a higher fee and resubmit (same sponsor nonce, so only one version can ever land)." },
      { n: 7, action: "(optional hygiene) clear the delegation, by the same private route",
        cli: `cast mktx ${eoa} --auth $(cast wallet sign-auth 0x0000000000000000000000000000000000000000 --nonce <EOA_NONCE_NOW> --chain ${CID} --private-key <EOA_KEY>) ` +
             `--nonce <SPONSOR_NONCE_NOW> --chain ${CID} --gas-limit 60000 --gas-price ${MAXFEE} --priority-gas-price ${TIP} --private-key <SPONSOR_KEY>  # then step 4-5`,
        note: "with the immutable-destination delegate this is optional, not required for safety" },
    ],
    atomicity: "Inside the transaction there is no window: the authorization is processed before the call, so the sweeper " +
               "is replaced and the assets leave together. The window is before it, which is why steps 3-5 keep it private.",
    agentIdentity: "If a rescued token is an agent identity (ERC-8004 / ERC-8373), the stolen key can also anchor a " +
                   "terminal_owner record before the rescue lands, ending the identity even though the token is saved. " +
                   "Treat the identity as possibly lost if the attacker acts first (SPEC.md §2).",
  };
}

const TOOLS = {
  diagnose_7702: {
    description: "Check whether an address has an active EIP-7702 delegation, and to what. Read-only.",
    inputSchema: { type: "object", required: ["address"], properties: {
      address: { type: "string" }, rpc: { type: "string" } } },
    handler: diagnose_7702,
  },
  scan_nfts: {
    description: "Report how many tokens of a collection an address holds, and (given a fromId/toId range) which ids. Read-only.",
    inputSchema: { type: "object", required: ["address", "contract"], properties: {
      address: { type: "string" }, contract: { type: "string" },
      fromId: { type: "number" }, toId: { type: "number" }, rpc: { type: "string" } } },
    handler: scan_nfts,
  },
  simulate_rescue: {
    description: "Prove, on a throwaway mainnet fork, that the given token ids can be rescued from a 7702-compromised EOA to SAFE in one atomic tx. Uses anvil cheatcodes — needs NO victim private key.",
    inputSchema: { type: "object", required: ["eoa", "safe", "wrap", "ids"], properties: {
      eoa: { type: "string" }, safe: { type: "string" }, wrap: { type: "string" },
      ids: { type: "array", items: { type: "number" } }, rpc: { type: "string" } } },
    handler: simulate_rescue,
  },
  build_rescue_plan: {
    description: "Emit the exact steps for the real rescue: sign the 7702 authorization, build the type-4 transaction offline, check the EOA nonce, submit through a private route with revert protection (never the public mempool). PLAN ONLY: does not sign or broadcast anything.",
    inputSchema: { type: "object", required: ["eoa", "safe", "wrap", "ids"], properties: {
      eoa: { type: "string" }, safe: { type: "string" }, wrap: { type: "string" },
      ids: { type: "array", items: { type: "number" } }, sponsor: { type: "string" },
      rpc: { type: "string", description: "optional, read-only: chain id, nonces and base fee" },
      privateRpc: { type: "string", description: "private submission route with revert protection (default: Flashbots Protect on mainnet/Sepolia)" },
      chainId: { type: "number" }, eoaNonce: { type: "number" }, sponsorNonce: { type: "number" },
      gasLimit: { type: "number" }, maxFeeGwei: { type: "number" }, tipGwei: { type: "number" } } },
    handler: build_rescue_plan,
  },
};

// ---------- MCP stdio JSON-RPC ----------
const send = (msg) => process.stdout.write(JSON.stringify(msg) + "\n");
const ok = (id, result) => send({ jsonrpc: "2.0", id, result });
const err = (id, message) => send({ jsonrpc: "2.0", id, error: { code: -32000, message } });

function handle(req) {
  const { id, method, params } = req;
  if (method === "initialize")
    return ok(id, { protocolVersion: "2024-11-05", capabilities: { tools: {} },
      serverInfo: { name: "eip7702-rescue", version: "0.1.0" } });
  if (method === "notifications/initialized" || method === "notifications/cancelled") return;
  if (method === "tools/list")
    return ok(id, { tools: Object.entries(TOOLS).map(([name, t]) =>
      ({ name, description: t.description, inputSchema: t.inputSchema })) });
  if (method === "tools/call") {
    const t = TOOLS[params?.name];
    if (!t) return err(id, `unknown tool: ${params?.name}`);
    try {
      const out = t.handler(params.arguments || {});
      return ok(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] });
    } catch (e) {
      return ok(id, { content: [{ type: "text", text: "ERROR: " + (e.message || String(e)) }], isError: true });
    }
  }
  if (id !== undefined) err(id, `unknown method: ${method}`);
}

let buf = "";
process.stdin.on("data", (d) => {
  buf += d;
  let nl;
  while ((nl = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (line) try { handle(JSON.parse(line)); } catch { /* ignore non-JSON */ }
  }
});
process.stderr.write("eip7702-rescue MCP server ready (stdio)\n");
