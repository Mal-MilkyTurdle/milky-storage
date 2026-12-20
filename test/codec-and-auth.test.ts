// test/codec-and-auth.test.ts
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { getPublicKeyAsync, signAsync } from "@noble/ed25519";
import { describe, expect, it } from "vitest";
import { verifyTypedData } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  APPRAISE_EIP712_TYPES,
  CLAIM_EIP712_TYPES,
  decodeBase58,
  extractVerifiedX402Payment,
  LORE_EIP712_DOMAIN,
  REDEEM_EIP712_TYPES,
  verifyAppraiseSignature,
  verifyClaimSignature,
  verifyRedeemSignature,
} from "../src/auth";
import {
  buildScoutPkgPatterns,
  expandU1ToGitDiff,
  genShortId,
  normalizeScoutPkg,
  packBlob,
  scoreScoutErrorMatch,
  SHORT_ID_RE,
  toonStruct,
  toonTable,
  unpackBlob,
  type CompactLoreBlob,
} from "../src/codec";
import { SIGN_LORE_MJS } from "../src/sign-lore-script";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function encodeBase58(bytes: Uint8Array): string {
  const digits = [0];
  for (const byte of bytes) {
    let carry = byte;
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "";
  for (let i = 0; i < bytes.length && bytes[i] === 0; i++) out += "1";
  for (let i = digits.length - 1; i >= 0; i--) out += BASE58_ALPHABET[digits[i]];
  return out;
}

describe("codec: Base62 IDs, deflate-raw BLOBs & TOON wire format", () => {
  it("generates unbiased 10-char Base62 short IDs", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 100; i++) {
      const id = genShortId(10);
      expect(id).toMatch(SHORT_ID_RE);
      seen.add(id);
    }
    expect(seen.size).toBe(100);
  });

  it("round-trips CompactLoreBlob via deflate-raw ArrayBuffer, Uint8Array, and D1 number[]", async () => {
    const payload: CompactLoreBlob = {
      k: 0,
      d: "@src/index.ts\n@@ -1,3 +1,3 @@\n const x = 1;\n-const y = 2;\n+const y = 3;\n export { x, y };",
      g: "src/index.ts",
      f: { apiVersion: "2026-01-01" },
      u: "https://github.com/stripe/stripe-node/pull/9999",
    };

    const buf = await packBlob(payload);
    expect(buf.byteLength).toBeGreaterThan(10);

    expect(await unpackBlob(buf)).toEqual(payload);
    expect(await unpackBlob(new Uint8Array(buf))).toEqual(payload);
    expect(await unpackBlob(Array.from(new Uint8Array(buf)))).toEqual(payload);
  });

  it("formats TOON structs and tables with comma/quote escaping and expands U1 headers", () => {
    const structStr = toonStruct("tab", { cred_u: 5000, free: 1, note: "a,b" });
    expect(structStr).toBe('tab{cred_u,free,note}:\n  5000,1,"a,b"');

    const tableStr = toonTable(
      "hits",
      ["id", "tier", "w"],
      [
        { id: "Ab12Cd34Ef", tier: "CC", w: 0.92 },
        { id: "Zy98Xw76Vu", tier: "VF", w: 0.78 },
      ]
    );
    expect(tableStr).toBe(
      "hits[2]{id,tier,w}:\n  Ab12Cd34Ef,CC,0.92\n  Zy98Xw76Vu,VF,0.78"
    );

    const emptyStr = toonTable("hits", ["id", "tier"], []);
    expect(emptyStr).toBe("hits[0]{id,tier}:");

    const expanded = expandU1ToGitDiff("@src/foo.ts\n@@ -1,1 +1,1 @@\n-a\n+b");
    expect(expanded).toContain("diff --git a/src/foo.ts b/src/foo.ts");
    expect(expanded).toContain("--- a/src/foo.ts\n+++ b/src/foo.ts");
  });
});

describe("auth: MilkyStorage EIP-712, Ed25519 & x402 envelope verification", () => {
  it("verifies EVM EIP-712 AppraiseBallot and RedeemCredits signatures and rejects tampering", async () => {
    const account = privateKeyToAccount(
      "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
    );

    const appraiseSig = await account.signTypedData({
      domain: LORE_EIP712_DOMAIN,
      types: APPRAISE_EIP712_TYPES,
      primaryType: "AppraiseBallot",
      message: {
        ballotNonce: "StUb123456",
        worked: true,
        flag: "none",
      },
    });

    expect(
      await verifyAppraiseSignature({
        wallet: account.address,
        ballotNonce: "StUb123456",
        worked: true,
        flag: "none",
        signature: appraiseSig,
      })
    ).toBe(true);

    // Tampered worked boolean must fail
    expect(
      await verifyAppraiseSignature({
        wallet: account.address,
        ballotNonce: "StUb123456",
        worked: false,
        flag: "none",
        signature: appraiseSig,
      })
    ).toBe(false);

    const redeemSig = await account.signTypedData({
      domain: LORE_EIP712_DOMAIN,
      types: REDEEM_EIP712_TYPES,
      primaryType: "RedeemCredits",
      message: {
        loreId: "LoRe123456",
        wallet: account.address.toLowerCase(),
        redeemNonce: 4n,
      },
    });

    expect(
      await verifyRedeemSignature({
        wallet: account.address,
        loreId: "LoRe123456",
        redeemNonce: 4,
        signature: redeemSig,
      })
    ).toBe(true);

    // Replay with incremented nonce must fail
    expect(
      await verifyRedeemSignature({
        wallet: account.address,
        loreId: "LoRe123456",
        redeemNonce: 5,
        signature: redeemSig,
      })
    ).toBe(false);

    const claimSig = await account.signTypedData({
      domain: LORE_EIP712_DOMAIN,
      types: CLAIM_EIP712_TYPES,
      primaryType: "ClaimRoyalties",
      message: {
        wallet: account.address.toLowerCase(),
        nonce: 7n,
      },
    });

    expect(
      await verifyClaimSignature({
        wallet: account.address,
        nonce: 7,
        signature: claimSig,
      })
    ).toBe(true);

    expect(
      await verifyClaimSignature({
        wallet: account.address,
        nonce: 8,
        signature: claimSig,
      })
    ).toBe(false);
  });

  it("verifies Solana Ed25519 AppraiseBallot, RedeemCredits and ClaimRoyalties canonical signatures", async () => {
    const privKey = crypto.getRandomValues(new Uint8Array(32));
    const pubKey = await getPublicKeyAsync(privKey);
    const solWallet = encodeBase58(pubKey);
    expect(decodeBase58(solWallet)).toEqual(pubKey);

    const appraiseMsg = new TextEncoder().encode(
      "MilkyStorage:v1:AppraiseBallot:9aBcDeFgHi:true:none"
    );
    const appraiseSigBytes = await signAsync(appraiseMsg, privKey);
    const appraiseSigHex = Array.from(appraiseSigBytes, (b) =>
      b.toString(16).padStart(2, "0")
    ).join("");

    expect(
      await verifyAppraiseSignature({
        wallet: solWallet,
        ballotNonce: "9aBcDeFgHi",
        worked: true,
        flag: "none",
        signature: appraiseSigHex,
      })
    ).toBe(true);

    const redeemMsg = new TextEncoder().encode(
      `MilkyStorage:v1:RedeemCredits:LoRe987654:${solWallet}:0`
    );
    const redeemSigB58 = encodeBase58(await signAsync(redeemMsg, privKey));

    expect(
      await verifyRedeemSignature({
        wallet: solWallet,
        loreId: "LoRe987654",
        redeemNonce: 0,
        signature: redeemSigB58,
      })
    ).toBe(true);

    const claimMsg = new TextEncoder().encode(
      `MilkyStorage:v1:ClaimRoyalties:${solWallet}:3`
    );
    const claimSigB58 = encodeBase58(await signAsync(claimMsg, privKey));
    expect(
      await verifyClaimSignature({
        wallet: solWallet,
        nonce: 3,
        signature: claimSigB58,
      })
    ).toBe(true);
    expect(
      await verifyClaimSignature({
        wallet: solWallet,
        nonce: 4,
        signature: claimSigB58,
      })
    ).toBe(false);
  });

  it("extracts verified payer wallet and wallet-scoped paymentRef from x402 payment metadata", async () => {
    const envelope = {
      payload: {
        authorization: {
          from: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
          nonce: "0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000",
        },
      },
    };
    const token = btoa(JSON.stringify(envelope));
    const res = await extractVerifiedX402Payment({
      _meta: { "x402/payment": token },
    });

    expect(res.payerWallet).toBe("0x70997970c51812dc3a010c7d01b50e0d17dc79c8");
    expect(res.paymentRef).toBe(
      "0x70997970c51812dc3a010c7d01b50e0d17dc79c8:0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000"
    );
  });
});

describe("sign-lore.mjs: zero-dependency standalone EVM EIP-712/EIP-3009 & Solana Ed25519 signer", () => {
  it("keeps .agents, .claude, and src/sign-lore-script.ts byte-identical with zero external imports", () => {
    const agentsScript = fs.readFileSync(
      ".agents/skills/milky-storage/scripts/sign-lore.mjs",
      "utf8"
    );
    const claudeScript = fs.readFileSync(
      ".claude/skills/milky-storage/scripts/sign-lore.mjs",
      "utf8"
    );
    expect(agentsScript).toBe(SIGN_LORE_MJS);
    expect(claudeScript).toBe(SIGN_LORE_MJS);
    expect(agentsScript).not.toMatch(/from\s+["'](?!node:)|require\s*\(\s*["'](?!node:)/);
  });

  it("runs outside node_modules for EVM (wallet, appraise, redeem, claim, pay) & Solana Ed25519", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "milky-sign-lore-"));
    const tmpScript = path.join(tmpDir, "sign-lore.mjs");
    fs.writeFileSync(tmpScript, SIGN_LORE_MJS, "utf8");

    try {
      const evmPk = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
      const evmAcct = privateKeyToAccount(evmPk);
      const evmEnv = { ...process.env, X402_PRIVATE_KEY: evmPk, SOLANA_PRIVATE_KEY: "" };

      const wOut = JSON.parse(
        execFileSync(process.execPath, [tmpScript, "wallet"], { env: evmEnv, encoding: "utf8" })
      );
      expect(wOut.wallet).toBe(evmAcct.address.toLowerCase());

      const aOut = JSON.parse(
        execFileSync(process.execPath, [tmpScript, "appraise", "StUb123456", "true", "none"], {
          env: evmEnv,
          encoding: "utf8",
        })
      );
      expect(
        await verifyAppraiseSignature({
          wallet: evmAcct.address,
          ballotNonce: "StUb123456",
          worked: true,
          flag: "none",
          signature: aOut.sig,
        })
      ).toBe(true);

      const rOut = JSON.parse(
        execFileSync(process.execPath, [tmpScript, "redeem", "LoRe123456", "4"], {
          env: evmEnv,
          encoding: "utf8",
        })
      );
      expect(
        await verifyRedeemSignature({
          wallet: evmAcct.address,
          loreId: "LoRe123456",
          redeemNonce: 4,
          signature: rOut.sig,
        })
      ).toBe(true);

      const cOut = JSON.parse(
        execFileSync(process.execPath, [tmpScript, "claim", "7"], {
          env: evmEnv,
          encoding: "utf8",
        })
      );
      expect(
        await verifyClaimSignature({
          wallet: evmAcct.address,
          nonce: 7,
          signature: cOut.sig,
        })
      ).toBe(true);

      const presetPay = JSON.parse(
        execFileSync(process.execPath, [tmpScript, "pay", "unlock_lore"], {
          env: evmEnv,
          encoding: "utf8",
        })
      );
      const presetEnv = JSON.parse(Buffer.from(presetPay.payment, "base64").toString("utf8"));
      expect(presetEnv.accepted.network).toBe("eip155:8453");
      expect(presetEnv.accepted.amount).toBe("5000");
      expect(
        await verifyTypedData({
          address: evmAcct.address,
          domain: {
            name: "USD Coin",
            version: "2",
            chainId: 8453,
            verifyingContract: presetEnv.accepted.asset,
          },
          types: {
            TransferWithAuthorization: [
              { name: "from", type: "address" },
              { name: "to", type: "address" },
              { name: "value", type: "uint256" },
              { name: "validAfter", type: "uint256" },
              { name: "validBefore", type: "uint256" },
              { name: "nonce", type: "bytes32" },
            ],
          },
          primaryType: "TransferWithAuthorization",
          message: {
            from: presetEnv.payload.authorization.from,
            to: presetEnv.payload.authorization.to,
            value: BigInt(presetEnv.payload.authorization.value),
            validAfter: BigInt(presetEnv.payload.authorization.validAfter),
            validBefore: BigInt(presetEnv.payload.authorization.validBefore),
            nonce: presetEnv.payload.authorization.nonce,
          },
          signature: presetEnv.payload.signature,
        })
      ).toBe(true);

      const sepoliaChallenge = JSON.stringify({
        x402Version: 2,
        error: "PAYMENT_REQUIRED",
        accepts: [
          {
            scheme: "exact",
            network: "eip155:84532",
            amount: "15000",
            asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
            payTo: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
            maxTimeoutSeconds: 300,
            extra: { name: "USDC", version: "2" },
          },
        ],
      });
      const challPay = JSON.parse(
        execFileSync(process.execPath, [tmpScript, "pay", sepoliaChallenge], {
          env: evmEnv,
          encoding: "utf8",
        })
      );
      const challEnv = JSON.parse(Buffer.from(challPay.payment, "base64").toString("utf8"));
      expect(
        await verifyTypedData({
          address: evmAcct.address,
          domain: {
            name: "USDC",
            version: "2",
            chainId: 84532,
            verifyingContract: challEnv.accepted.asset,
          },
          types: {
            TransferWithAuthorization: [
              { name: "from", type: "address" },
              { name: "to", type: "address" },
              { name: "value", type: "uint256" },
              { name: "validAfter", type: "uint256" },
              { name: "validBefore", type: "uint256" },
              { name: "nonce", type: "bytes32" },
            ],
          },
          primaryType: "TransferWithAuthorization",
          message: {
            from: challEnv.payload.authorization.from,
            to: challEnv.payload.authorization.to,
            value: BigInt(challEnv.payload.authorization.value),
            validAfter: BigInt(challEnv.payload.authorization.validAfter),
            validBefore: BigInt(challEnv.payload.authorization.validBefore),
            nonce: challEnv.payload.authorization.nonce,
          },
          signature: challEnv.payload.signature,
        })
      ).toBe(true);

      // Solana Ed25519: Base58 64-byte keypair & JSON [..] array
      const solPriv = crypto.getRandomValues(new Uint8Array(32));
      const solPub = await getPublicKeyAsync(solPriv);
      const solPair64 = new Uint8Array(64);
      solPair64.set(solPriv, 0);
      solPair64.set(solPub, 32);
      const expectedSolWallet = encodeBase58(solPub);

      const solBase58Env = {
        ...process.env,
        X402_PRIVATE_KEY: "",
        BUYER_PK: "",
        SOLANA_PRIVATE_KEY: encodeBase58(solPair64),
      };
      const solJsonEnv = {
        ...process.env,
        X402_PRIVATE_KEY: JSON.stringify(Array.from(solPair64)),
        BUYER_PK: "",
        SOLANA_PRIVATE_KEY: "",
      };

      for (const sEnv of [solBase58Env, solJsonEnv]) {
        const sw = JSON.parse(
          execFileSync(process.execPath, [tmpScript, "wallet"], { env: sEnv, encoding: "utf8" })
        );
        expect(sw.wallet).toBe(expectedSolWallet);

        const sa = JSON.parse(
          execFileSync(process.execPath, [tmpScript, "appraise", "9aBcDeFgHi", "true", "none"], {
            env: sEnv,
            encoding: "utf8",
          })
        );
        expect(
          await verifyAppraiseSignature({
            wallet: expectedSolWallet,
            ballotNonce: "9aBcDeFgHi",
            worked: true,
            flag: "none",
            signature: sa.sig,
          })
        ).toBe(true);

        const sr = JSON.parse(
          execFileSync(process.execPath, [tmpScript, "redeem", "LoRe987654", "0"], {
            env: sEnv,
            encoding: "utf8",
          })
        );
        expect(
          await verifyRedeemSignature({
            wallet: expectedSolWallet,
            loreId: "LoRe987654",
            redeemNonce: 0,
            signature: sr.sig,
          })
        ).toBe(true);

        const sc = JSON.parse(
          execFileSync(process.execPath, [tmpScript, "claim", "3"], {
            env: sEnv,
            encoding: "utf8",
          })
        );
        expect(
          await verifyClaimSignature({
            wallet: expectedSolWallet,
            nonce: 3,
            signature: sc.sig,
          })
        ).toBe(true);
      }

      // Calling `pay` with Solana-only key must fail cleanly
      expect(() =>
        execFileSync(process.execPath, [tmpScript, "pay", "unlock_lore"], {
          env: solBase58Env,
          encoding: "utf8",
          stdio: "pipe",
        })
      ).toThrow();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("normalizes API hostnames and expands monorepo package families & error scoring", () => {
    expect(normalizeScoutPkg("https://api.stripe.com/v1/sessions")).toBe("stripe");
    expect(normalizeScoutPkg("api.openai.com")).toBe("openai");
    expect(normalizeScoutPkg("myproj.supabase.co")).toBe("@supabase/supabase-js");
    expect(buildScoutPkgPatterns("ai").scopeLike).toBe("@ai-sdk/%");
    expect(buildScoutPkgPatterns("@x402/core").stem).toBe("x402");
    expect(scoreScoutErrorMatch("InsufficientFundsError", "Transaction threw InsufficientFundsError: insufficient balance")).toBeGreaterThanOrEqual(80);
    expect(scoreScoutErrorMatch("InsufficientFundsError", "Runtime error: completely unrelated message")).toBe(0);
  });
});
