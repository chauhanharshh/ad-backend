import crypto from "node:crypto";
import { getEnv } from "../config/env.js";

const ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12; // 96-bit IV recommended for GCM
const AUTH_TAG_LENGTH = 16;

export interface KeyRing {
  currentVersion: string;
  keys: Record<string, Buffer>;
}

function getDefaultKeyRing(): KeyRing {
  const env = getEnv();
  return {
    currentVersion: env.PII_CURRENT_KEY_VERSION,
    keys: env.piiKeys,
  };
}

/**
 * Encrypts plaintext using AES-256-GCM with a fresh 96-bit random IV per record.
 * Format: <version>:<ivHex>:<authTagHex>:<ciphertextHex>
 */
export function encryptPii(plaintext: string, keyRing?: KeyRing): string {
  const ring = keyRing ?? getDefaultKeyRing();
  const key = ring.keys[ring.currentVersion];
  if (!key) {
    throw new Error(`Encryption key version "${ring.currentVersion}" not found`);
  }

  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });

  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return [
    ring.currentVersion,
    iv.toString("hex"),
    authTag.toString("hex"),
    encrypted.toString("hex"),
  ].join(":");
}

/**
 * Decrypts AES-256-GCM payload encrypted by encryptPii.
 * Supports key rotation by looking up the version prefix in the key ring.
 */
export function decryptPii(payload: string, keyRing?: KeyRing): string {
  const ring = keyRing ?? getDefaultKeyRing();
  const parts = payload.split(":");
  if (parts.length !== 4) {
    throw new Error("Invalid encrypted PII payload format");
  }

  const [version, ivHex, tagHex, ciphertextHex] = parts as [
    string,
    string,
    string,
    string,
  ];
  const key = ring.keys[version];
  if (!key) {
    throw new Error(`Decryption key version "${version}" not found`);
  }

  const iv = Buffer.from(ivHex, "hex");
  const authTag = Buffer.from(tagHex, "hex");
  const ciphertext = Buffer.from(ciphertextHex, "hex");

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

/** Re-encrypts a payload using the current key version (for key rotation). */
export function rotatePiiCiphertext(payload: string, keyRing?: KeyRing): string {
  const plaintext = decryptPii(payload, keyRing);
  return encryptPii(plaintext, keyRing);
}

/** SHA-256 hex digest for tokens, device fingerprints, and backup codes. */
export function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

/** Generates a URL-safe cryptographically random token. */
export function generateSecureToken(byteLength = 32): string {
  return crypto.randomBytes(byteLength).toString("base64url");
}

/** Constant-time string comparison. */
export function safeCompare(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/** Computes a deterministic device fingerprint hash from IP + User-Agent. */
export function computeDeviceHash(ip: string, userAgent: string): string {
  return sha256Hex(`${ip}|${userAgent}`);
}
