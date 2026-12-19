import crypto from "node:crypto";
import { getEnv } from "../config/env.js";
import { logger } from "./logger.js";
import { BadRequestError } from "../utils/errors.js";
/**
 * Password policy:
 * - Minimum 12 characters, maximum 128 characters
 * - At least 1 uppercase, 1 lowercase, 1 digit, 1 special character
 */
export function validatePasswordPolicy(password) {
    if (password.length < 12) {
        return "Password must be at least 12 characters long";
    }
    if (password.length > 128) {
        return "Password must not exceed 128 characters";
    }
    if (!/[a-z]/.test(password)) {
        return "Password must contain at least one lowercase letter";
    }
    if (!/[A-Z]/.test(password)) {
        return "Password must contain at least one uppercase letter";
    }
    if (!/[0-9]/.test(password)) {
        return "Password must contain at least one number";
    }
    if (!/[^A-Za-z0-9]/.test(password)) {
        return "Password must contain at least one special character";
    }
    return null;
}
/**
 * Checks HaveIBeenPwned Passwords API using k-anonymity (first 5 chars of SHA-1).
 * Fails open with a warning log if the external API is unreachable or times out.
 */
export async function isPasswordBreached(password) {
    const env = getEnv();
    if (!env.ENABLE_HIBP_CHECK)
        return false;
    const sha1 = crypto
        .createHash("sha1")
        .update(password, "utf8")
        .digest("hex")
        .toUpperCase();
    const prefix = sha1.slice(0, 5);
    const suffix = sha1.slice(5);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
        const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
            headers: { "Add-Padding": "true" },
            signal: controller.signal,
        });
        if (!res.ok) {
            logger.warn({ status: res.status }, "HIBP API returned non-200; failing open");
            return false;
        }
        const text = await res.text();
        const lines = text.split("\n");
        for (const line of lines) {
            const [hashSuffix] = line.trim().split(":");
            if (hashSuffix === suffix) {
                return true;
            }
        }
        return false;
    }
    catch (err) {
        logger.warn({ err }, "HIBP check failed/timed out; failing open");
        return false;
    }
    finally {
        clearTimeout(timer);
    }
}
export async function assertStrongUnbreachedPassword(password) {
    const policyError = validatePasswordPolicy(password);
    if (policyError) {
        throw new BadRequestError(policyError);
    }
    const breached = await isPasswordBreached(password);
    if (breached) {
        throw new BadRequestError("This password has appeared in a known data breach. Please choose a different password.");
    }
}
