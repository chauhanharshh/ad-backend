import crypto from "node:crypto";
import { generateSecret, generateURI, verifySync } from "otplib";
import QRCode from "qrcode";
import { prisma } from "../../lib/prisma.js";
import { decryptPii, encryptPii, sha256Hex } from "../../lib/crypto.js";
import { BadRequestError, ForbiddenError, UnauthorizedError, } from "../../utils/errors.js";
import { verifyPassword } from "./password.service.js";
import { PRIVILEGED_ROLES } from "../../middleware/auth.js";
const BACKUP_CODE_COUNT = 8;
function generateBackupCodePlaintext() {
    const raw = crypto.randomBytes(4).toString("hex").toUpperCase();
    return `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
}
async function replaceBackupCodes(userId) {
    const plainCodes = Array.from({ length: BACKUP_CODE_COUNT }, () => generateBackupCodePlaintext());
    await prisma.$transaction([
        prisma.totpBackupCode.deleteMany({ where: { userId } }),
        prisma.totpBackupCode.createMany({
            data: plainCodes.map((code) => ({
                userId,
                codeHash: sha256Hex(code.replace(/-/g, "").toUpperCase()),
            })),
        }),
    ]);
    return plainCodes;
}
export async function beginTotpEnrollment(userId, email) {
    const user = await prisma.user.findUnique({
        where: { id: userId },
        select: { totpEnabled: true },
    });
    if (!user) {
        throw new UnauthorizedError("User not found");
    }
    if (user.totpEnabled) {
        throw new BadRequestError("2FA is already enabled on this account");
    }
    const secret = generateSecret();
    const otpauthUri = generateURI({
        issuer: "Avaialable.com",
        label: email,
        secret,
    });
    const qrDataUrl = await QRCode.toDataURL(otpauthUri);
    await prisma.user.update({
        where: { id: userId },
        data: { totpSecretEncrypted: encryptPii(secret) },
    });
    return { otpauthUri, qrDataUrl, manualSecret: secret };
}
export async function verifyAndEnableTotp(userId, code) {
    const user = await prisma.user.findUnique({
        where: { id: userId },
        select: { totpSecretEncrypted: true, totpEnabled: true },
    });
    if (!user?.totpSecretEncrypted) {
        throw new BadRequestError("2FA enrollment has not been started");
    }
    const secret = decryptPii(user.totpSecretEncrypted);
    const result = verifySync({ secret, token: code.trim() });
    if (!result.valid) {
        throw new BadRequestError("Invalid 2FA verification code");
    }
    await prisma.user.update({
        where: { id: userId },
        data: { totpEnabled: true },
    });
    const backupCodes = await replaceBackupCodes(userId);
    return { backupCodes };
}
export async function verifyTotpOrBackupCode(userId, code, isBackupCode = false) {
    const user = await prisma.user.findUnique({
        where: { id: userId },
        select: { totpEnabled: true, totpSecretEncrypted: true },
    });
    if (!user?.totpEnabled || !user.totpSecretEncrypted) {
        throw new BadRequestError("2FA is not enabled for this account");
    }
    if (isBackupCode) {
        const normalized = code.replace(/-/g, "").trim().toUpperCase();
        const hash = sha256Hex(normalized);
        // Atomically consume a single-use unused backup code
        const updated = await prisma.totpBackupCode.updateMany({
            where: { userId, codeHash: hash, usedAt: null },
            data: { usedAt: new Date() },
        });
        return updated.count === 1;
    }
    const secret = decryptPii(user.totpSecretEncrypted);
    const result = verifySync({ secret, token: code.trim() });
    return result.valid;
}
export async function regenerateBackupCodes(userId, code) {
    const ok = await verifyTotpOrBackupCode(userId, code, false);
    if (!ok) {
        throw new UnauthorizedError("Invalid 2FA code");
    }
    return replaceBackupCodes(userId);
}
export async function disableTotp(userId, role, password, code) {
    if (PRIVILEGED_ROLES.includes(role)) {
        throw new ForbiddenError("2FA cannot be disabled for admin and staff accounts");
    }
    const user = await prisma.user.findUnique({
        where: { id: userId },
        select: { passwordHash: true, totpEnabled: true },
    });
    if (!user?.totpEnabled) {
        throw new BadRequestError("2FA is not enabled");
    }
    if (user.passwordHash) {
        const validPassword = await verifyPassword(user.passwordHash, password);
        if (!validPassword) {
            throw new UnauthorizedError("Invalid password");
        }
    }
    const validCode = await verifyTotpOrBackupCode(userId, code, false);
    if (!validCode) {
        throw new UnauthorizedError("Invalid 2FA code");
    }
    await prisma.$transaction([
        prisma.user.update({
            where: { id: userId },
            data: { totpEnabled: false, totpSecretEncrypted: null },
        }),
        prisma.totpBackupCode.deleteMany({ where: { userId } }),
    ]);
}
