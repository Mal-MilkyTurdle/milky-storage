#!/usr/bin/env node
// .claude/skills/milky-storage/scripts/sign-lore.mjs
import { privateKeyToAccount } from "viem/accounts";

const pk = process.env.X402_PRIVATE_KEY || process.env.BUYER_PK;
if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) {
  console.error("ERR_MISSING_KEY: Set X402_PRIVATE_KEY (0x... 32-byte hex) in environment.");
  process.exit(1);
}

const [mode, arg1, arg2, arg3 = "none"] = process.argv.slice(2);
const account = privateKeyToAccount(pk);
const domain = { name: "MilkyStorage", version: "1" };

if (mode === "wallet") {
  console.log(JSON.stringify({ wallet: account.address.toLowerCase() }));
  process.exit(0);
}

if (mode === "appraise" && arg1 && (arg2 === "true" || arg2 === "false")) {
  const worked = arg2 === "true";
  const sig = await account.signTypedData({
    domain,
    types: {
      AppraiseBallot: [
        { name: "ballotNonce", type: "string" },
        { name: "worked", type: "bool" },
        { name: "flag", type: "string" },
      ],
    },
    primaryType: "AppraiseBallot",
    message: { ballotNonce: arg1, worked, flag: arg3 },
  });
  console.log(JSON.stringify({ stub: arg1, worked, flag: arg3, sig }));
  process.exit(0);
}

if (mode === "redeem" && arg1 && arg2 !== undefined) {
  const nonce = BigInt(arg2);
  const wallet = account.address.toLowerCase();
  const sig = await account.signTypedData({
    domain,
    types: {
      RedeemCredits: [
        { name: "loreId", type: "string" },
        { name: "wallet", type: "string" },
        { name: "redeemNonce", type: "uint256" },
      ],
    },
    primaryType: "RedeemCredits",
    message: { loreId: arg1, wallet, redeemNonce: nonce },
  });
  console.log(JSON.stringify({ id: arg1, wallet, nonce: Number(nonce), sig }));
  process.exit(0);
}

if (mode === "claim" && arg1 !== undefined) {
  const nonce = BigInt(arg1);
  const wallet = account.address.toLowerCase();
  const sig = await account.signTypedData({
    domain,
    types: {
      ClaimRoyalties: [
        { name: "wallet", type: "string" },
        { name: "nonce", type: "uint256" },
      ],
    },
    primaryType: "ClaimRoyalties",
    message: { wallet, nonce },
  });
  console.log(JSON.stringify({ wallet, sweep: true, nonce: Number(nonce), sig }));
  process.exit(0);
}

console.error(
  "Usage: sign-lore.mjs <wallet | appraise <stub> <true|false> [flag] | redeem <id> <nonce> | claim <nonce>>"
);
process.exit(1);
