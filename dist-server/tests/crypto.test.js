import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { decryptPii, encryptPii, rotatePiiCiphertext, safeCompare, sha256Hex, } from "../server/src/lib/crypto.js";
describe("AES-256-GCM PII Crypto Utilities", () => {
    const keyV1 = crypto.randomBytes(32);
    const keyV2 = crypto.randomBytes(32);
    const ringV1 = {
        currentVersion: "v1",
        keys: { v1: keyV1 },
    };
    const ringV2 = {
        currentVersion: "v2",
        keys: { v1: keyV1, v2: keyV2 },
    };
    it("encrypts and decrypts roundtrip with unique 96-bit IVs", () => {
        const plaintext = "27AABCU9603R1ZM";
        const c1 = encryptPii(plaintext, ringV1);
        const c2 = encryptPii(plaintext, ringV1);
        expect(c1).not.toBe(c2);
        expect(c1.startsWith("v1:")).toBe(true);
        expect(decryptPii(c1, ringV1)).toBe(plaintext);
        expect(decryptPii(c2, ringV1)).toBe(plaintext);
    });
    it("detects tampering on ciphertext or auth tag", () => {
        const ciphertext = encryptPii("+91-9876543210", ringV1);
        const parts = ciphertext.split(":");
        // Flip a hex character in the ciphertext portion
        const tamperedData = (parts[3][0] === "a" ? "b" : "a") + parts[3].slice(1);
        const tampered = [parts[0], parts[1], parts[2], tamperedData].join(":");
        expect(() => decryptPii(tampered, ringV1)).toThrow();
    });
    it("supports key rotation from v1 to v2", () => {
        const secret = "JBSWY3DPEHPK3PXP";
        const encryptedV1 = encryptPii(secret, ringV1);
        expect(encryptedV1.startsWith("v1:")).toBe(true);
        // Decryptable with ringV2
        expect(decryptPii(encryptedV1, ringV2)).toBe(secret);
        // Rotate to v2
        const encryptedV2 = rotatePiiCiphertext(encryptedV1, ringV2);
        expect(encryptedV2.startsWith("v2:")).toBe(true);
        expect(decryptPii(encryptedV2, ringV2)).toBe(secret);
        // Old ringV1 cannot decrypt v2
        expect(() => decryptPii(encryptedV2, ringV1)).toThrow();
    });
    it("computes sha256Hex and constant-time safeCompare", () => {
        expect(sha256Hex("abc")).toHaveLength(64);
        expect(safeCompare("secret-token", "secret-token")).toBe(true);
        expect(safeCompare("secret-token", "secret-tokeN")).toBe(false);
        expect(safeCompare("short", "longer")).toBe(false);
    });
});
