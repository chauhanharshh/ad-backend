import { PrismaClient } from "@prisma/client";
import { decryptPii, encryptPii } from "./crypto.js";
const globalForPrisma = globalThis;
export const prisma = globalForPrisma.prisma ??
    new PrismaClient({
        log: process.env.NODE_ENV === "development" ? ["warn", "error"] : ["error"],
    });
if (process.env.NODE_ENV !== "production") {
    globalForPrisma.prisma = prisma;
}
/**
 * Encrypts designated PII fields before writing to PostgreSQL.
 */
export function encryptUserPii(input) {
    const out = {};
    if (input.phone !== undefined) {
        out.phoneEncrypted = input.phone ? encryptPii(input.phone) : null;
    }
    if (input.gstin !== undefined) {
        out.gstinEncrypted = input.gstin ? encryptPii(input.gstin) : null;
    }
    if (input.billingAddress !== undefined) {
        out.billingAddressEncrypted = input.billingAddress
            ? encryptPii(JSON.stringify(input.billingAddress))
            : null;
    }
    if (input.totpSecret !== undefined) {
        out.totpSecretEncrypted = input.totpSecret
            ? encryptPii(input.totpSecret)
            : null;
    }
    return out;
}
/**
 * Decrypts designated PII fields after reading from PostgreSQL.
 */
export function decryptUserPii(record) {
    return {
        phone: record.phoneEncrypted ? decryptPii(record.phoneEncrypted) : null,
        gstin: record.gstinEncrypted ? decryptPii(record.gstinEncrypted) : null,
        billingAddress: record.billingAddressEncrypted
            ? JSON.parse(decryptPii(record.billingAddressEncrypted))
            : null,
    };
}
