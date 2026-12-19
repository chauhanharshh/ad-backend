import crypto from "node:crypto";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { resetEnvCache } from "../server/src/config/env.js";
import { assertStrongUnbreachedPassword, isPasswordBreached, validatePasswordPolicy, } from "../server/src/lib/hibp.js";
import { hashPassword, verifyPassword, } from "../server/src/modules/auth/password.service.js";
describe("Password Hashing & HIBP Breached Check", () => {
    beforeAll(() => {
        process.env.NODE_ENV = "test";
        process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
        process.env.JWT_ACCESS_SECRET = "test-secret-key-at-least-32-chars-long!!";
        process.env.PII_CURRENT_KEY_VERSION = "v1";
        process.env.PII_ENCRYPTION_KEY_v1 = "0".repeat(64);
        process.env.ENABLE_HIBP_CHECK = "true";
        resetEnvCache();
    });
    afterEach(() => {
        vi.restoreAllMocks();
    });
    it("hashes and verifies passwords with Argon2id", async () => {
        const pw = "StrongP@ssword2026!";
        const hash = await hashPassword(pw);
        expect(hash.startsWith("$argon2id$")).toBe(true);
        expect(await verifyPassword(hash, pw)).toBe(true);
        expect(await verifyPassword(hash, "WrongPassword!1")).toBe(false);
        expect(await verifyPassword(null, pw)).toBe(false);
    });
    it("enforces password complexity policy", () => {
        expect(validatePasswordPolicy("Short1!")).toContain("at least 12");
        expect(validatePasswordPolicy("alllowercase123!")).toContain("uppercase");
        expect(validatePasswordPolicy("NoSpecialChars123")).toContain("special");
        expect(validatePasswordPolicy("ValidStrongPass1!")).toBeNull();
    });
    it("detects breached password via HIBP k-anonymity API (mocked)", async () => {
        const pw = "BreachedPass123!";
        const sha1 = crypto
            .createHash("sha1")
            .update(pw)
            .digest("hex")
            .toUpperCase();
        const suffix = sha1.slice(5);
        vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(`${suffix}:42\r\n00000000000000000000000000000000000:1`, {
            status: 200,
        }));
        expect(await isPasswordBreached(pw)).toBe(true);
        vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(`${suffix}:42`, { status: 200 }));
        await expect(assertStrongUnbreachedPassword(pw)).rejects.toThrow(/data breach/i);
    });
    it("fails open when HIBP API is unreachable", async () => {
        vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new Error("Network down"));
        expect(await isPasswordBreached("StrongP@ssword2026!")).toBe(false);
    });
});
