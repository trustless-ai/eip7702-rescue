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
//   build_rescue_plan — emit the exact tx sequence + calldata for the real run (no broadcast)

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

function build_rescue_plan({ eoa, safe, wrap, ids, sponsor = "<sponsor address>" }) {
  const rescueCalldata = sh("cast", ["calldata", "rescue(address,uint256[])", wrap, `[${ids.join(",")}]`]);
  return {
    WARNING: "This is a PLAN ONLY. Nothing is signed or broadcast. Executing the real rescue " +
             "is a separate, deliberate human step requiring the victim EOA key (to sign the 7702 " +
             "authorization) and a funded sponsor key. Verify every field before broadcasting.",
    steps: [
      { n: 1, action: "deploy RescueDelegate", from: sponsor, constructorArgs: { safe },
        note: "destination is immutable; the delegate can only ever move assets to `safe`" },
      { n: 2, action: "victim EOA signs 7702 authorization", authority: eoa, delegateTo: "<RescueDelegate from step 1>",
        cli: `cast wallet sign-auth <RescueDelegate> --private-key <EOA_KEY>` },
      { n: 3, action: "sponsor sends ONE atomic type-4 tx (auth + rescue)", from: sponsor, to: eoa,
        cli: `cast send ${eoa} "rescue(address,uint256[])" ${wrap} "[${ids.join(",")}]" --auth <AUTH> --private-key <SPONSOR_KEY>`,
        rescueCalldata },
      { n: 4, action: "(optional hygiene) clear delegation", cli: `cast send ${eoa} --auth $(cast wallet sign-auth 0x0 ...) --private-key <SPONSOR_KEY>`,
        note: "with the hardened immutable-destination delegate this is optional, not required for safety" },
    ],
    atomicity: "Steps 2+3 are a single transaction: the 7702 authorization is processed before the call, " +
               "so the sweeper is replaced AND the assets leave in the same block — no window, even with a compromised key.",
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
    description: "Emit the exact transaction sequence + calldata for the real rescue. PLAN ONLY — does not sign or broadcast anything.",
    inputSchema: { type: "object", required: ["eoa", "safe", "wrap", "ids"], properties: {
      eoa: { type: "string" }, safe: { type: "string" }, wrap: { type: "string" },
      ids: { type: "array", items: { type: "number" } }, sponsor: { type: "string" } } },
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
