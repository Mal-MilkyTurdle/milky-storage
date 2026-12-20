#!/usr/bin/env node
// .agents/skills/milky-storage/scripts/sign-lore.mjs
// Zero-dependency MilkyStorage signer (Node >=22): EVM EIP-712, x402 EIP-3009, Solana Ed25519.
import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
} from "node:crypto";

const DEFAULT_VAULT = "0x54990501ac52a35aCD598107C2b052A21d5e35B3";

const PRESETS = {
  unlock_lore: "5000",
  refuel_pod: "10000",
  open_pod: "15000",
  inscribe_lore: "20000",
};

const NETWORKS = {
  base: {
    caip2: "eip155:8453",
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    name: "USD Coin",
    version: "2",
  },
  "eip155:8453": {
    caip2: "eip155:8453",
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    name: "USD Coin",
    version: "2",
  },
  "base-sepolia": {
    caip2: "eip155:84532",
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    name: "USDC",
    version: "2",
  },
  "eip155:84532": {
    caip2: "eip155:84532",
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    name: "USDC",
    version: "2",
  },
};

// --- Base58 (Solana keys & signatures) ---
const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function encodeBase58(bytes) {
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
  for (let i = digits.length - 1; i >= 0; i--) out += B58_ALPHABET[digits[i]];
  return out;
}

function decodeBase58(input) {
  const bytes = [0];
  for (const ch of input) {
    const val = B58_ALPHABET.indexOf(ch);
    if (val < 0) throw new Error("Invalid Base58 character");
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (let i = 0; i < input.length && input[i] === "1"; i++) bytes.push(0);
  return Uint8Array.from(bytes.reverse());
}

// --- Ethereum Keccak-256 (0x01 domain padding, NOT NIST SHA3-256) ---
const U64_MASK = 0xffffffffffffffffn;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

function rotl64(x, n) {
  return n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & U64_MASK;
}

function keccak256(msg) {
  const rate = 136;
  const rem = msg.length % rate;
  const padLen = msg.length + (rate - rem);
  const padded = new Uint8Array(padLen);
  padded.set(msg);
  padded[msg.length] ^= 0x01;
  padded[padLen - 1] ^= 0x80;

  const st = new Array(25).fill(0n);
  const bc = new Array(5).fill(0n);

  for (let off = 0; off < padLen; off += rate) {
    for (let i = 0; i < 17; i++) {
      const b = off + i * 8;
      let v = 0n;
      for (let k = 0; k < 8; k++) v |= BigInt(padded[b + k]) << BigInt(k * 8);
      st[i] ^= v;
    }
    for (let r = 0; r < 24; r++) {
      for (let i = 0; i < 5; i++) {
        bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
      }
      for (let i = 0; i < 5; i++) {
        const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
        for (let j = 0; j < 25; j += 5) st[i + j] ^= t;
      }
      let t = st[1];
      for (let i = 0; i < 24; i++) {
        const j = KECCAK_PILN[i];
        bc[0] = st[j];
        st[j] = rotl64(t, KECCAK_ROTC[i]);
        t = bc[0];
      }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) bc[i] = st[j + i];
        for (let i = 0; i < 5; i++) {
          st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
      }
      st[0] ^= KECCAK_RC[r];
    }
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let v = st[i];
    for (let k = 0; k < 8; k++) {
      out[i * 8 + k] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  return out;
}

function keccakUtf8(text) {
  return keccak256(new TextEncoder().encode(text));
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function hexToBytes(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  return Uint8Array.from(Buffer.from(clean, "hex"));
}

function bigIntToBytes32(n) {
  const hex = n.toString(16).padStart(64, "0");
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

function bytesToBigInt(bytes) {
  return BigInt("0x" + (bytesToHex(bytes) || "0"));
}

// --- secp256k1 & RFC 6979 ECDSA (low-S, v = 27 | 28) ---
const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const INF_POINT = { x: 0n, y: 1n, z: 0n };

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a, m) {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error("Non-invertible scalar");
  return t < 0n ? t + m : t;
}

function pointDouble(pt) {
  if (pt.z === 0n || pt.y === 0n) return INF_POINT;
  const y2 = mod(pt.y * pt.y, SECP_P);
  const s = mod(4n * pt.x * y2, SECP_P);
  const m = mod(3n * pt.x * pt.x, SECP_P);
  const x3 = mod(m * m - 2n * s, SECP_P);
  const y4 = mod(y2 * y2, SECP_P);
  const y3 = mod(m * (s - x3) - 8n * y4, SECP_P);
  const z3 = mod(2n * pt.y * pt.z, SECP_P);
  return { x: x3, y: y3, z: z3 };
}

function pointAdd(p1, p2) {
  if (p1.z === 0n) return p2;
  if (p2.z === 0n) return p1;
  const z1z1 = mod(p1.z * p1.z, SECP_P);
  const z2z2 = mod(p2.z * p2.z, SECP_P);
  const u1 = mod(p1.x * z2z2, SECP_P);
  const u2 = mod(p2.x * z1z1, SECP_P);
  const s1 = mod(p1.y * p2.z * z2z2, SECP_P);
  const s2 = mod(p2.y * p1.z * z1z1, SECP_P);
  if (u1 === u2) {
    return s1 === s2 ? pointDouble(p1) : INF_POINT;
  }
  const h = mod(u2 - u1, SECP_P);
  const r = mod(s2 - s1, SECP_P);
  const h2 = mod(h * h, SECP_P);
  const h3 = mod(h * h2, SECP_P);
  const u1h2 = mod(u1 * h2, SECP_P);
  const x3 = mod(r * r - h3 - 2n * u1h2, SECP_P);
  const y3 = mod(r * (u1h2 - x3) - s1 * h3, SECP_P);
  const z3 = mod(h * p1.z * p2.z, SECP_P);
  return { x: x3, y: y3, z: z3 };
}

function pointMulG(scalar) {
  let res = INF_POINT;
  let addend = { x: SECP_GX, y: SECP_GY, z: 1n };
  let k = scalar;
  while (k > 0n) {
    if (k & 1n) res = pointAdd(res, addend);
    addend = pointDouble(addend);
    k >>= 1n;
  }
  if (res.z === 0n) throw new Error("Point at infinity");
  const zInv = modInv(res.z, SECP_P);
  const zInv2 = mod(zInv * zInv, SECP_P);
  const zInv3 = mod(zInv2 * zInv, SECP_P);
  return {
    x: mod(res.x * zInv2, SECP_P),
    y: mod(res.y * zInv3, SECP_P),
  };
}

function toChecksumAddress(addr) {
  const lower = addr.toLowerCase().replace(/^0x/, "");
  const hashHex = bytesToHex(keccakUtf8(lower));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    out += parseInt(hashHex[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

function deriveEvmWallet(privHex) {
  const privBytes = hexToBytes(privHex);
  const privScalar = bytesToBigInt(privBytes);
  if (privScalar <= 0n || privScalar >= SECP_N) {
    throw new Error("ERR_INVALID_EVM_KEY: Private key out of secp256k1 range.");
  }
  const pub = pointMulG(privScalar);
  const pub64 = concatBytes(bigIntToBytes32(pub.x), bigIntToBytes32(pub.y));
  const addrBytes = keccak256(pub64).subarray(12);
  const addressLower = "0x" + bytesToHex(addrBytes);
  return {
    kind: "evm",
    privBytes,
    privScalar,
    addressLower,
    addressChecksum: toChecksumAddress(addressLower),
  };
}

function signDigestSecp256k1(digest32, privBytes, privScalar) {
  const z = mod(bytesToBigInt(digest32), SECP_N);
  const h1 = bigIntToBytes32(z);
  let v = Buffer.alloc(32, 0x01);
  let k = Buffer.alloc(32, 0x00);

  const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
  k = hmac(k, concatBytes(v, Uint8Array.of(0x00), privBytes, h1));
  v = hmac(k, v);
  k = hmac(k, concatBytes(v, Uint8Array.of(0x01), privBytes, h1));
  v = hmac(k, v);

  while (true) {
    v = hmac(k, v);
    const candK = bytesToBigInt(v);
    if (candK >= 1n && candK < SECP_N) {
      const rPt = pointMulG(candK);
      if (rPt.x < SECP_N && rPt.x !== 0n) {
        const r = rPt.x;
        let yParity = Number(rPt.y & 1n);
        let s = mod(modInv(candK, SECP_N) * mod(z + r * privScalar, SECP_N), SECP_N);
        if (s !== 0n) {
          if (s > (SECP_N >> 1n)) {
            s = SECP_N - s;
            yParity ^= 1;
          }
          const recV = (27 + yParity).toString(16).padStart(2, "0");
          return "0x" + bytesToHex(bigIntToBytes32(r)) + bytesToHex(bigIntToBytes32(s)) + recV;
        }
      }
    }
    k = hmac(k, concatBytes(v, Uint8Array.of(0x00)));
    v = hmac(k, v);
  }
}

// --- EIP-712 Encoders ---
function padAddress32(addr) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) {
    throw new Error(`Invalid EVM address: ${addr}`);
  }
  return concatBytes(new Uint8Array(12), hexToBytes(addr));
}

function encodeBool32(b) {
  return bigIntToBytes32(b ? 1n : 0n);
}

const TYPE_DOMAIN_MILKY = keccakUtf8("EIP712Domain(string name,string version)");
const DOMAIN_SEP_MILKY = keccak256(
  concatBytes(TYPE_DOMAIN_MILKY, keccakUtf8("MilkyStorage"), keccakUtf8("1"))
);
const TYPE_APPRAISE = keccakUtf8("AppraiseBallot(string ballotNonce,bool worked,string flag)");
const TYPE_REDEEM = keccakUtf8("RedeemCredits(string loreId,string wallet,uint256 redeemNonce)");
const TYPE_CLAIM = keccakUtf8("ClaimRoyalties(string wallet,uint256 nonce)");
const TYPE_DOMAIN_TOKEN = keccakUtf8(
  "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
);
const TYPE_TRANSFER_AUTH = keccakUtf8(
  "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
);

function eip712Digest(domainSep, structHash) {
  return keccak256(concatBytes(Uint8Array.of(0x19, 0x01), domainSep, structHash));
}

// --- Solana Ed25519 ---
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function deriveSolanaWallet(raw) {
  let bytes;
  const trimmed = raw.trim();
  if (trimmed.startsWith("[")) {
    const arr = JSON.parse(trimmed);
    if (!Array.isArray(arr) || (arr.length !== 32 && arr.length !== 64)) {
      throw new Error("Solana JSON key must be a 32- or 64-byte array.");
    }
    bytes = Uint8Array.from(arr);
  } else {
    bytes = decodeBase58(trimmed);
  }
  if (bytes.length !== 32 && bytes.length !== 64) {
    throw new Error("Solana key must decode to 32 or 64 bytes.");
  }
  const seed = bytes.subarray(0, 32);
  const privKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const spki = createPublicKey(privKey).export({ type: "spki", format: "der" });
  const pub = new Uint8Array(spki.subarray(-32));
  if (bytes.length === 64) {
    for (let i = 0; i < 32; i++) {
      if (bytes[32 + i] !== pub[i]) {
        throw new Error("Solana 64-byte keypair public key mismatch.");
      }
    }
  }
  return {
    kind: "solana",
    privKey,
    wallet: encodeBase58(pub),
  };
}

function loadWallet(preferSolana) {
  const rawPrimary = (process.env.X402_PRIVATE_KEY || process.env.BUYER_PK || "").trim();
  const rawSol = (process.env.SOLANA_PRIVATE_KEY || "").trim();

  if (preferSolana) {
    if (rawSol) return deriveSolanaWallet(rawSol);
    if (rawPrimary && !/^0x[0-9a-fA-F]{64}$/.test(rawPrimary)) {
      return deriveSolanaWallet(rawPrimary);
    }
    throw new Error("ERR_MISSING_SOLANA_KEY: Set SOLANA_PRIVATE_KEY (Base58 or [..] keypair).");
  }

  if (rawPrimary) {
    if (/^0x[0-9a-fA-F]{64}$/.test(rawPrimary)) return deriveEvmWallet(rawPrimary);
    try {
      return deriveSolanaWallet(rawPrimary);
    } catch {
      throw new Error(
        "ERR_BAD_KEY: X402_PRIVATE_KEY must be 0x + 64 hex chars (EVM) or Solana Base58/[..] key."
      );
    }
  }
  if (rawSol) return deriveSolanaWallet(rawSol);
  throw new Error(
    "ERR_MISSING_KEY: Set X402_PRIVATE_KEY (0x... 32-byte hex) or SOLANA_PRIVATE_KEY in environment."
  );
}

// --- CLI Parsing & Commands ---
const rawArgs = process.argv.slice(2);
const flags = {};
const positional = [];
for (let i = 0; i < rawArgs.length; i++) {
  const a = rawArgs[i];
  if (a === "--solana") {
    flags.solana = "true";
  } else if (a.startsWith("--")) {
    const eq = a.indexOf("=");
    if (eq !== -1) {
      flags[a.slice(2, eq)] = a.slice(eq + 1);
    } else if (i + 1 < rawArgs.length) {
      flags[a.slice(2)] = rawArgs[++i];
    } else {
      flags[a.slice(2)] = "true";
    }
  } else {
    positional.push(a);
  }
}

const [mode, arg1, arg2, arg3 = "none"] = positional;

function fail(msg) {
  console.error(msg);
  process.exit(1);
}

if (mode === "pay") {
  if (!arg1) {
    fail("Usage: sign-lore.mjs pay <challenge_json | unlock_lore | open_pod | refuel_pod | inscribe_lore> [--net base|base-sepolia] [--to 0x...]");
  }
  const rawEvm = (process.env.X402_PRIVATE_KEY || process.env.BUYER_PK || "").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(rawEvm)) {
    fail("ERR_EVM_KEY_REQUIRED: x402 pay requires an EVM 0x... 64-hex key in X402_PRIVATE_KEY (or BUYER_PK).");
  }
  const w = deriveEvmWallet(rawEvm);

  let accepted;
  let resource;
  if (arg1.trim().startsWith("{")) {
    let parsed;
    try {
      parsed = JSON.parse(arg1);
    } catch {
      fail("ERR_BAD_CHALLENGE_JSON: Could not parse challenge JSON.");
    }
    const unwrapped = parsed?._meta?.["x402/error"] ?? parsed;
    if (unwrapped?.resource) resource = unwrapped.resource;
    accepted = Array.isArray(unwrapped?.accepts) ? unwrapped.accepts[0] : unwrapped;
    if (!accepted || !accepted.network || !accepted.amount || !accepted.asset || !accepted.payTo) {
      fail("ERR_BAD_CHALLENGE_JSON: Missing accepted requirement fields (network, amount, asset, payTo).");
    }
  } else {
    const amount = PRESETS[arg1];
    if (!amount) {
      fail(`ERR_UNKNOWN_TOOL_PRESET: '${arg1}'. Expected challenge JSON or one of: ${Object.keys(PRESETS).join(", ")}`);
    }
    const netKey = (flags.net || process.env.NETWORK || "base").toLowerCase();
    const netCfg = NETWORKS[netKey];
    if (!netCfg) fail(`ERR_UNSUPPORTED_NET: '${netKey}'. Use base or base-sepolia.`);
    const payTo = (flags.to || process.env.MILKY_VAULT_ADDRESS || DEFAULT_VAULT).trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(payTo)) fail(`ERR_BAD_PAYTO: '${payTo}'`);
    accepted = {
      scheme: "exact",
      network: netCfg.caip2,
      amount,
      asset: netCfg.asset,
      payTo,
      maxTimeoutSeconds: 300,
      extra: { name: netCfg.name, version: netCfg.version },
    };
  }

  const netStr = String(accepted.network);
  const chainId = netStr.startsWith("eip155:")
    ? BigInt(netStr.slice(7))
    : BigInt(NETWORKS[netStr]?.caip2?.slice(7) ?? 8453);
  const tokenName = accepted.extra?.name ?? (chainId === 84532n ? "USDC" : "USD Coin");
  const tokenVersion = accepted.extra?.version ?? "2";
  const maxTimeout = Number(accepted.maxTimeoutSeconds ?? 300);
  const nowSec = Math.floor(Date.now() / 1000);
  const nonceHex = "0x" + randomBytes(32).toString("hex");
  const authorization = {
    from: w.addressChecksum,
    to: toChecksumAddress(accepted.payTo),
    value: String(accepted.amount),
    validAfter: "0",
    validBefore: String(nowSec + maxTimeout),
    nonce: nonceHex,
  };

  const domainSep = keccak256(
    concatBytes(
      TYPE_DOMAIN_TOKEN,
      keccakUtf8(tokenName),
      keccakUtf8(tokenVersion),
      bigIntToBytes32(chainId),
      padAddress32(accepted.asset)
    )
  );
  const structHash = keccak256(
    concatBytes(
      TYPE_TRANSFER_AUTH,
      padAddress32(authorization.from),
      padAddress32(authorization.to),
      bigIntToBytes32(BigInt(authorization.value)),
      bigIntToBytes32(BigInt(authorization.validAfter)),
      bigIntToBytes32(BigInt(authorization.validBefore)),
      hexToBytes(authorization.nonce)
    )
  );
  const signature = signDigestSecp256k1(
    eip712Digest(domainSep, structHash),
    w.privBytes,
    w.privScalar
  );
  const envelope = {
    x402Version: 2,
    ...(resource ? { resource } : {}),
    accepted,
    payload: { authorization, signature },
  };
  const payment = Buffer.from(JSON.stringify(envelope)).toString("base64");
  console.log(
    JSON.stringify({
      payment,
      payer: w.addressLower,
      amount: String(accepted.amount),
      network: accepted.network,
      payTo: accepted.payTo,
    })
  );
  process.exit(0);
}

let w;
try {
  w = loadWallet(Boolean(flags.solana));
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
}

if (mode === "wallet") {
  console.log(JSON.stringify({ wallet: w.kind === "evm" ? w.addressLower : w.wallet }));
  process.exit(0);
}

if (mode === "appraise" && arg1 && (arg2 === "true" || arg2 === "false")) {
  const worked = arg2 === "true";
  let sig;
  if (w.kind === "evm") {
    const structHash = keccak256(
      concatBytes(TYPE_APPRAISE, keccakUtf8(arg1), encodeBool32(worked), keccakUtf8(arg3))
    );
    sig = signDigestSecp256k1(
      eip712Digest(DOMAIN_SEP_MILKY, structHash),
      w.privBytes,
      w.privScalar
    );
  } else {
    const msg = `MilkyStorage:v1:AppraiseBallot:${arg1}:${worked}:${arg3}`;
    sig = encodeBase58(cryptoSign(null, Buffer.from(msg, "utf8"), w.privKey));
  }
  console.log(JSON.stringify({ stub: arg1, worked, flag: arg3, sig }));
  process.exit(0);
}

if (mode === "redeem" && arg1 && arg2 !== undefined && /^\d+$/.test(arg2)) {
  const nonce = BigInt(arg2);
  let walletStr;
  let sig;
  if (w.kind === "evm") {
    walletStr = w.addressLower;
    const structHash = keccak256(
      concatBytes(TYPE_REDEEM, keccakUtf8(arg1), keccakUtf8(walletStr), bigIntToBytes32(nonce))
    );
    sig = signDigestSecp256k1(
      eip712Digest(DOMAIN_SEP_MILKY, structHash),
      w.privBytes,
      w.privScalar
    );
  } else {
    walletStr = w.wallet;
    const msg = `MilkyStorage:v1:RedeemCredits:${arg1}:${walletStr}:${nonce}`;
    sig = encodeBase58(cryptoSign(null, Buffer.from(msg, "utf8"), w.privKey));
  }
  console.log(JSON.stringify({ id: arg1, wallet: walletStr, nonce: Number(nonce), sig }));
  process.exit(0);
}

if (mode === "claim" && arg1 !== undefined && /^\d+$/.test(arg1)) {
  const nonce = BigInt(arg1);
  let walletStr;
  let sig;
  if (w.kind === "evm") {
    walletStr = w.addressLower;
    const structHash = keccak256(
      concatBytes(TYPE_CLAIM, keccakUtf8(walletStr), bigIntToBytes32(nonce))
    );
    sig = signDigestSecp256k1(
      eip712Digest(DOMAIN_SEP_MILKY, structHash),
      w.privBytes,
      w.privScalar
    );
  } else {
    walletStr = w.wallet;
    const msg = `MilkyStorage:v1:ClaimRoyalties:${walletStr}:${nonce}`;
    sig = encodeBase58(cryptoSign(null, Buffer.from(msg, "utf8"), w.privKey));
  }
  console.log(JSON.stringify({ wallet: walletStr, sweep: true, nonce: Number(nonce), sig }));
  process.exit(0);
}

fail(
  "Usage: sign-lore.mjs <wallet | appraise <stub> <true|false> [flag] | redeem <id> <nonce> | claim <nonce> | pay <challenge_json|tool> [--net base|base-sepolia] [--to 0x...]>"
);
