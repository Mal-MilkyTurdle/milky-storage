// scripts/e2e-buyer.ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { toClientEvmSigner } from "@x402/evm";
import { withX402Client } from "agents/x402";
import { createPublicClient, http, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base, baseSepolia } from "viem/chains";
import {
  APPRAISE_EIP712_TYPES,
  LORE_EIP712_DOMAIN,
  REDEEM_EIP712_TYPES,
} from "../src/auth";

const MCP_URL = process.env.MCP_URL ?? "http://127.0.0.1:8787/mcp";
const NETWORK = (process.env.NETWORK ?? "base-sepolia") as "base" | "base-sepolia";
const BUYER_PK = process.env.BUYER_PK as Hex | undefined;
const RUN_FULL_CREDIT_CYCLE = process.argv.includes("--full-cycle");

if (!BUYER_PK || !/^0x[0-9a-fA-F]{64}$/.test(BUYER_PK)) {
  console.error("Missing BUYER_PK=0x... (funded with USDC on Base or Base Sepolia)");
  process.exit(1);
}

const USDC_BY_NET: Record<"base" | "base-sepolia", Hex> = {
  base: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "base-sepolia": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
};

const ERC20_BALANCE_ABI = [
  {
    name: "balanceOf",
    type: "function",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
] as const;

function textOf(res: Awaited<ReturnType<Client["callTool"]>>): string {
  const content = Array.isArray(res.content) ? res.content : [];
  const txt =
    content.find((c): c is { type: "text"; text: string } => c.type === "text" && typeof c.text === "string")
      ?.text ?? "";
  if (res.isError) {
    throw new Error(`MCP Tool Error: ${txt}`);
  }
  return txt;
}

function parseToonStruct(toon: string, structName: string): Record<string, string> {
  const re = new RegExp(`^${structName}\\{([^}]+)\\}:\\n\\s{2}(.+)$`, "m");
  const m = toon.match(re);
  if (!m) throw new Error(`Missing TOON struct '${structName}' in:\n${toon}`);
  const keys = m[1].split(",");
  const vals = m[2].split(",");
  return Object.fromEntries(keys.map((k, idx) => [k, vals[idx] ?? ""]));
}

function parseFirstToonRow(toon: string, tableName: string): Record<string, string> | null {
  const re = new RegExp(`^${tableName}\\[(\\d+)\\]\\{([^}]+)\\}:(?:\\n\\s{2}(.+))?`, "m");
  const m = toon.match(re);
  if (!m || Number(m[1]) === 0 || !m[3]) return null;
  const cols = m[2].split(",");
  const vals = m[3].split(",");
  return Object.fromEntries(cols.map((c, idx) => [c, vals[idx] ?? ""]));
}

async function main() {
  const account = privateKeyToAccount(BUYER_PK!);
  const chain = NETWORK === "base" ? base : baseSepolia;
  const pub = createPublicClient({ chain, transport: http(process.env.BASE_RPC_URL) });

  const startUsdc = await pub.readContract({
    address: USDC_BY_NET[NETWORK],
    abi: ERC20_BALANCE_ABI,
    functionName: "balanceOf",
    args: [account.address],
  });

  console.log(`Buyer wallet : ${account.address}`);
  console.log(`Network      : ${NETWORK} (USDC balance: ${Number(startUsdc) / 1e6} USDC)`);
  console.log(`MCP endpoint : ${MCP_URL}\n`);

  const transport = new StreamableHTTPClientTransport(new URL(MCP_URL));
  const rawClient = new Client({ name: "milky-e2e-buyer", version: "1.0.0" }, { capabilities: {} });
  await rawClient.connect(transport);

  const paidClient = withX402Client(rawClient, {
    network: NETWORK,
    account: toClientEvmSigner(account, pub),
    maxPaymentValue: BigInt(50_000), // Hard client safety ceiling: $0.05 USDC max per tool call
  });

  // 1. Free scout_lore ($0.00)
  let scoutText = textOf(
    await rawClient.callTool({
      name: "scout_lore",
      arguments: { pkg: "stripe", wallet: account.address, fmt: "toon" },
    })
  );
  console.log("1. scout_lore ->\n" + scoutText + "\n");

  let firstHit = parseFirstToonRow(scoutText, "hits");

  // Self-seed if local DB has not run the harvester cron yet
  if (!firstHit) {
    console.log("Catalog empty; seeding initial entry via paid inscribe_lore ($0.02 USDC)...");
    const inscribeText = textOf(
      await paidClient.callTool(null, {
        name: "inscribe_lore",
        arguments: {
          pkg: "stripe",
          ver: ">=16.0.0 <18.0.0",
          st: 400,
          err: "parameter_unknown",
          cause: "UNDOC_PARAM",
          fix: {
            k: "patch",
            diff: [
              "@src/checkout.ts",
              "@@ -10,3 +10,3 @@",
              " const session = await stripe.checkout.sessions.create({",
              "-  payment_method_Collection: 'always',",
              "+  payment_method_collection: 'always',",
              " });",
            ].join("\n"),
          },
          fmt: "toon",
        },
      })
    );
    console.log("inscribe_lore ->\n" + inscribeText + "\n");

    scoutText = textOf(
      await rawClient.callTool({
        name: "scout_lore",
        arguments: { pkg: "stripe", wallet: account.address, fmt: "toon" },
      })
    );
    firstHit = parseFirstToonRow(scoutText, "hits");
  }

  if (!firstHit?.id) throw new Error("No lore ID available after scout/inscribe");
  const targetLoreId = firstHit.id;

  // 2. Paid unlock_lore ($0.005 USDC via x402) + gasless appraise_lore (+$0.0010 credit)
  const cycles = RUN_FULL_CREDIT_CYCLE ? 5 : 1;
  let latestCredits = 0;
  let latestNonce = 0;

  for (let i = 1; i <= cycles; i++) {
    const unlockText = textOf(
      await paidClient.callTool(null, {
        name: "unlock_lore",
        arguments: { id: targetLoreId, fmt: "toon" },
      })
    );
    const stub = parseToonStruct(unlockText, "stub");
    console.log(`2.${i} unlock_lore ($0.005 settled) -> stub=${stub.id}`);

    const appraiseSig = await account.signTypedData({
      domain: LORE_EIP712_DOMAIN,
      types: APPRAISE_EIP712_TYPES,
      primaryType: "AppraiseBallot",
      message: {
        ballotNonce: stub.id,
        worked: true,
        flag: "none",
      },
    });

    const appraiseText = textOf(
      await rawClient.callTool({
        name: "appraise_lore",
        arguments: {
          stub: stub.id,
          worked: true,
          flag: "none",
          sig: appraiseSig,
          fmt: "toon",
        },
      })
    );
    const receipt = parseToonStruct(appraiseText, "tab");
    const addedU = appraiseText.match(/^add_u:\s*(\d+)/m)?.[1] ?? "1000";
    latestCredits = Number(receipt.cred_u);
    console.log(
      `3.${i} appraise_lore ($0.00 gasless) -> +${addedU} uUSDC | balance=${latestCredits} uUSDC (free_unlocks=${receipt.free})`
    );
  }

  // 3. Optional 6th unlock via gasless redeem_lore ($0.00 on-chain)
  if (RUN_FULL_CREDIT_CYCLE && latestCredits >= 5000) {
    const tabScout = textOf(
      await rawClient.callTool({
        name: "scout_lore",
        arguments: { pkg: "stripe", wallet: account.address, fmt: "toon" },
      })
    );
    const tab = parseToonStruct(tabScout, "tab");
    latestNonce = Number(tab.nonce);

    const redeemSig = await account.signTypedData({
      domain: LORE_EIP712_DOMAIN,
      types: REDEEM_EIP712_TYPES,
      primaryType: "RedeemCredits",
      message: {
        loreId: targetLoreId,
        wallet: account.address.toLowerCase(),
        redeemNonce: BigInt(latestNonce),
      },
    });

    const redeemText = textOf(
      await rawClient.callTool({
        name: "redeem_lore",
        arguments: {
          id: targetLoreId,
          wallet: account.address,
          nonce: latestNonce,
          sig: redeemSig,
          fmt: "toon",
        },
      })
    );
    console.log("\n4. redeem_lore ($0.00 6th free unlock!) ->\n" + redeemText);
  }

  await rawClient.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
