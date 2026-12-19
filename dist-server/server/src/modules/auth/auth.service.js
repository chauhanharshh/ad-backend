import { Role, TokenType, UserStatus } from "@prisma/client";
import { prisma } from "../../lib/prisma.js";
import { getEnv } from "../../config/env.js";
import { generateSecureToken, sha256Hex } from "../../lib/crypto.js";
import { assertStrongUnbreachedPassword } from "../../lib/hibp.js";
import { emitMailEvent } from "../../lib/mailer-stub.js";
import { BadRequestError, ForbiddenError, UnauthorizedError, } from "../../utils/errors.js";
import { recordAuditLog } from "../audit/audit.service.js";
import { hashPassword, verifyPassword } from "./password.service.js";
import { createSessionFamily, detectAndRecordDevice, revokeAllUserSessions, } from "./session.service.js";
import { verifyTotpOrBackupCode } from "./totp.service.js";
import { PRIVILEGED_ROLES } from "../../middleware/auth.js";
const EMAIL_VERIFY_TTL_MS = 24 * 60 * 60 * 1000; // 24h
const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000; // 30m
async function issueVerificationToken(userId, type, ttlMs) {
    const raw = generateSecureToken(32);
    const tokenHash = sha256Hex(raw);
    const expiresAt = new Date(Date.now() + ttlMs);
    // Invalidate prior unused tokens of same type
    await prisma.verificationToken.updateMany({
        where: { userId, type, usedAt: null },
        data: { usedAt: new Date() },
    });
    await prisma.verificationToken.create({
        data: { userId, tokenHash, type, expiresAt },
    });
    return raw;
}
/**
 * Signup: CUSTOMER role only (enforced server-side; prevents mass assignment).
 * Enumeration-safe: returns generic success message even if email already exists.
 */
export async function signupCustomer(input, meta) {
    await assertStrongUnbreachedPassword(input.password);
    const existing = await prisma.user.findUnique({
        where: { email: input.email },
        select: { id: true, email: true, emailVerifiedAt: true },
    });
    if (existing) {
        // Do not reveal account existence; re-send verification if unverified
        if (!existing.emailVerifiedAt) {
            const token = await issueVerificationToken(existing.id, TokenType.EMAIL_VERIFY, EMAIL_VERIFY_TTL_MS);
            await emitMailEvent({
                type: "EMAIL_VERIFICATION",
                toEmail: existing.email,
                userId: existing.id,
                metadata: { token },
            });
        }
        return {
            message: "If your email is eligible, a verification link has been sent.",
        };
    }
    const passwordHash = await hashPassword(input.password);
    const user = await prisma.user.create({
        data: {
            name: input.name,
            email: input.email,
            passwordHash,
            companyName: input.companyName ?? null,
            role: Role.CUSTOMER, // Strictly hardcoded; never from client
            status: UserStatus.ACTIVE,
        },
        select: { id: true, email: true },
    });
    const token = await issueVerificationToken(user.id, TokenType.EMAIL_VERIFY, EMAIL_VERIFY_TTL_MS);
    await emitMailEvent({
        type: "EMAIL_VERIFICATION",
        toEmail: user.email,
        userId: user.id,
        metadata: { token },
    });
    await recordAuditLog({
        actorId: user.id,
        requestId: meta.requestId,
        action: "USER_SIGNUP",
        entityType: "User",
        entityId: user.id,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
    });
    return {
        message: "If your email is eligible, a verification link has been sent.",
    };
}
export async function verifyEmailToken(rawToken, meta) {
    const tokenHash = sha256Hex(rawToken);
    const record = await prisma.verificationToken.findUnique({
        where: { tokenHash },
    });
    if (!record ||
        record.type !== TokenType.EMAIL_VERIFY ||
        record.usedAt !== null ||
        record.expiresAt <= new Date()) {
        throw new BadRequestError("Invalid or expired verification token");
    }
    await prisma.$transaction([
        prisma.verificationToken.update({
            where: { id: record.id },
            data: { usedAt: new Date() },
        }),
        prisma.user.update({
            where: { id: record.userId },
            data: { emailVerifiedAt: new Date() },
        }),
    ]);
    await recordAuditLog({
        actorId: record.userId,
        requestId: meta.requestId,
        action: "EMAIL_VERIFIED",
        entityType: "User",
        entityId: record.userId,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
    });
}
export async function resendVerificationEmail(email) {
    const user = await prisma.user.findUnique({
        where: { email },
        select: { id: true, email: true, emailVerifiedAt: true, status: true },
    });
    if (user && user.status === UserStatus.ACTIVE && !user.emailVerifiedAt) {
        const token = await issueVerificationToken(user.id, TokenType.EMAIL_VERIFY, EMAIL_VERIFY_TTL_MS);
        await emitMailEvent({
            type: "EMAIL_VERIFICATION",
            toEmail: user.email,
            userId: user.id,
            metadata: { token },
        });
    }
    return {
        message: "If your account requires verification, a new link has been sent.",
    };
}
export async function loginWithPassword(input, meta) {
    const env = getEnv();
    const user = await prisma.user.findUnique({
        where: { email: input.email },
    });
    // Always run Argon2id verify (even if user not found) for constant-time behavior
    const isPasswordValid = await verifyPassword(user?.passwordHash, input.password);
    if (!user || user.status !== UserStatus.ACTIVE) {
        await recordAuditLog({
            requestId: meta.requestId,
            action: "LOGIN_FAILED",
            entityType: "User",
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
            metadata: { reason: "INVALID_CREDENTIALS" },
        });
        throw new UnauthorizedError("Invalid email or password");
    }
    // Check lockout
    if (user.lockedUntil && user.lockedUntil > new Date()) {
        throw new ForbiddenError("Account temporarily locked due to failed login attempts. Try again later or reset your password.", "ACCOUNT_LOCKED");
    }
    if (!isPasswordValid) {
        const nextAttempts = user.failedLoginAttempts + 1;
        const shouldLock = nextAttempts >= env.LOGIN_MAX_ATTEMPTS;
        const lockedUntil = shouldLock
            ? new Date(Date.now() + env.LOGIN_LOCKOUT_MINUTES * 60 * 1000)
            : null;
        await prisma.user.update({
            where: { id: user.id },
            data: {
                failedLoginAttempts: nextAttempts,
                lastFailedLoginAt: new Date(),
                lockedUntil,
            },
        });
        // Progressive delay (capped at 1500ms)
        const delayMs = Math.min(nextAttempts * 200, 1500);
        await new Promise((r) => setTimeout(r, delayMs));
        await recordAuditLog({
            actorId: user.id,
            requestId: meta.requestId,
            action: shouldLock ? "ACCOUNT_LOCKED" : "LOGIN_FAILED",
            entityType: "User",
            entityId: user.id,
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
            metadata: { failedAttempts: nextAttempts },
        });
        if (shouldLock) {
            await emitMailEvent({
                type: "ACCOUNT_LOCKED",
                toEmail: user.email,
                userId: user.id,
            });
        }
        throw new UnauthorizedError("Invalid email or password");
    }
    // Password matched: reset failed counters
    await prisma.user.update({
        where: { id: user.id },
        data: {
            failedLoginAttempts: 0,
            lockedUntil: null,
            lastLoginAt: new Date(),
        },
    });
    const isPrivileged = PRIVILEGED_ROLES.includes(user.role);
    const needs2faVerify = user.totpEnabled;
    const needs2faEnroll = isPrivileged && !user.totpEnabled;
    const scope = needs2faVerify || needs2faEnroll ? "2fa_pending" : "full";
    const session = await createSessionFamily({
        userId: user.id,
        role: user.role,
        scope,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
    });
    if (scope === "full") {
        await detectAndRecordDevice({
            userId: user.id,
            email: user.email,
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
        });
    }
    await recordAuditLog({
        actorId: user.id,
        requestId: meta.requestId,
        action: scope === "full" ? "LOGIN_SUCCESS" : "LOGIN_2FA_PENDING",
        entityType: "User",
        entityId: user.id,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
    });
    return {
        accessToken: session.accessToken,
        refreshToken: session.refreshToken,
        requires2FA: needs2faVerify,
        requires2FAEnrollment: needs2faEnroll,
        user: {
            id: user.id,
            email: user.email,
            name: user.name,
            role: user.role,
        },
    };
}
export async function complete2FALogin(opts, meta) {
    const valid = await verifyTotpOrBackupCode(opts.userId, opts.code, opts.isBackupCode);
    if (!valid) {
        await recordAuditLog({
            actorId: opts.userId,
            requestId: meta.requestId,
            action: "LOGIN_2FA_FAILED",
            entityType: "User",
            entityId: opts.userId,
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
        });
        throw new UnauthorizedError("Invalid two-factor authentication code");
    }
    // Revoke the 2fa_pending session and issue a full session
    await prisma.session.updateMany({
        where: { id: opts.currentSessionId, userId: opts.userId },
        data: { revokedAt: new Date() },
    });
    const fullSession = await createSessionFamily({
        userId: opts.userId,
        role: opts.role,
        scope: "full",
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
    });
    await detectAndRecordDevice({
        userId: opts.userId,
        email: opts.email,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
    });
    await recordAuditLog({
        actorId: opts.userId,
        requestId: meta.requestId,
        action: "LOGIN_SUCCESS",
        entityType: "User",
        entityId: opts.userId,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        metadata: { via2FA: true, isBackupCode: opts.isBackupCode },
    });
    return {
        accessToken: fullSession.accessToken,
        refreshToken: fullSession.refreshToken,
    };
}
export async function requestPasswordReset(email, meta) {
    const user = await prisma.user.findUnique({
        where: { email },
        select: { id: true, email: true, status: true },
    });
    if (user && user.status === UserStatus.ACTIVE) {
        const token = await issueVerificationToken(user.id, TokenType.PASSWORD_RESET, PASSWORD_RESET_TTL_MS);
        await emitMailEvent({
            type: "PASSWORD_RESET",
            toEmail: user.email,
            userId: user.id,
            metadata: { token },
        });
        await recordAuditLog({
            actorId: user.id,
            requestId: meta.requestId,
            action: "PASSWORD_RESET_REQUESTED",
            entityType: "User",
            entityId: user.id,
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
        });
    }
    return {
        message: "If an account exists for that email, a reset link has been sent.",
    };
}
export async function resetPasswordWithToken(rawToken, newPassword, meta) {
    await assertStrongUnbreachedPassword(newPassword);
    const tokenHash = sha256Hex(rawToken);
    const record = await prisma.verificationToken.findUnique({
        where: { tokenHash },
        include: { user: { select: { id: true, email: true } } },
    });
    if (!record ||
        record.type !== TokenType.PASSWORD_RESET ||
        record.usedAt !== null ||
        record.expiresAt <= new Date()) {
        throw new BadRequestError("Invalid or expired password reset token");
    }
    const passwordHash = await hashPassword(newPassword);
    await prisma.$transaction([
        prisma.verificationToken.update({
            where: { id: record.id },
            data: { usedAt: new Date() },
        }),
        prisma.user.update({
            where: { id: record.userId },
            data: {
                passwordHash,
                failedLoginAttempts: 0,
                lockedUntil: null,
            },
        }),
    ]);
    // Revoke all active sessions on password reset
    await revokeAllUserSessions(record.userId);
    await emitMailEvent({
        type: "PASSWORD_CHANGED",
        toEmail: record.user.email,
        userId: record.userId,
    });
    await recordAuditLog({
        actorId: record.userId,
        requestId: meta.requestId,
        action: "PASSWORD_RESET_COMPLETED",
        entityType: "User",
        entityId: record.userId,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
    });
}
export async function changePassword(userId, email, currentPassword, newPassword, meta) {
    const user = await prisma.user.findUnique({
        where: { id: userId },
        select: { passwordHash: true },
    });
    if (!user?.passwordHash) {
        throw new BadRequestError("Account does not have a local password set");
    }
    const ok = await verifyPassword(user.passwordHash, currentPassword);
    if (!ok) {
        throw new UnauthorizedError("Current password is incorrect");
    }
    await assertStrongUnbreachedPassword(newPassword);
    const newHash = await hashPassword(newPassword);
    await prisma.user.update({
        where: { id: userId },
        data: { passwordHash: newHash },
    });
    await revokeAllUserSessions(userId);
    await emitMailEvent({
        type: "PASSWORD_CHANGED",
        toEmail: email,
        userId,
    });
    await recordAuditLog({
        actorId: userId,
        requestId: meta.requestId,
        action: "PASSWORD_CHANGED",
        entityType: "User",
        entityId: userId,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
    });
}
