// test/codec-and-auth.test.ts
import { getPublicKeyAsync, signAsync } from "@noble/ed25519";
import { describe, expect, it } from "vitest";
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
  expandU1ToGitDiff,
  genShortId,
  packBlob,
  SHORT_ID_RE,
  toonStruct,
  toonTable,
  unpackBlob,
  type CompactLoreBlob,
} from "../src/codec";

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
