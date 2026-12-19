import crypto from "node:crypto";
import type { Role } from "@prisma/client";
import { prisma } from "../../lib/prisma.js";
import { getEnv } from "../../config/env.js";
import { computeDeviceHash, sha256Hex } from "../../lib/crypto.js";
import {
  createRefreshToken,
  signAccessToken,
  type AccessTokenScope,
} from "../../lib/tokens.js";
import { emitMailEvent } from "../../lib/mailer-stub.js";
import { NotFoundError, UnauthorizedError } from "../../utils/errors.js";
import { recordAuditLog } from "../audit/audit.service.js";

function summarizeUserAgent(ua: string | undefined): string {
  if (!ua) return "Unknown device";
  return ua.slice(0, 120);
}

export async function createSessionFamily(opts: {
  userId: string;
  role: Role;
  scope: AccessTokenScope;
  ipAddress: string;
  userAgent: string;
  impersonatedById?: string;
  ttlDaysOverride?: number;
}): Promise<{
  sessionId: string;
  accessToken: string;
  refreshToken: string;
  expiresAt: Date;
}> {
  const env = getEnv();
  const familyId = crypto.randomUUID();
  const { raw: refreshToken, hash: refreshTokenHash } = createRefreshToken();
  const ttlDays = opts.ttlDaysOverride ?? env.REFRESH_TOKEN_TTL_DAYS;
  const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000);
  const deviceHash = computeDeviceHash(opts.ipAddress, opts.userAgent);

  const session = await prisma.session.create({
    data: {
      userId: opts.userId,
      familyId,
      refreshTokenHash,
      deviceHash,
      ipAddress: opts.ipAddress,
      userAgent: opts.userAgent,
      deviceLabel: summarizeUserAgent(opts.userAgent),
      impersonatedById: opts.impersonatedById ?? null,
      expiresAt,
    },
  });

  const accessToken = await signAccessToken(
    {
      sub: opts.userId,
      role: opts.role,
      scope: opts.scope,
      sessionId: session.id,
      impersonatedById: opts.impersonatedById,
    },
    opts.impersonatedById ? "15m" : undefined
  );

  return { sessionId: session.id, accessToken, refreshToken, expiresAt };
}

/**
 * Refresh token rotation with reuse detection:
 * - If a previously rotated (revoked) refresh token is presented again,
 *   revoke the entire `familyId` immediately and log an audit alert.
 */
export async function rotateRefreshSession(opts: {
  rawRefreshToken: string;
  ipAddress: string;
  userAgent: string;
  requestId?: string;
}): Promise<{
  accessToken: string;
  refreshToken: string;
  userId: string;
  sessionId: string;
}> {
  const env = getEnv();
  const tokenHash = sha256Hex(opts.rawRefreshToken);

  const existing = await prisma.session.findUnique({
    where: { refreshTokenHash: tokenHash },
    include: {
      user: {
        select: { id: true, role: true, status: true, totpEnabled: true },
      },
    },
  });

  if (!existing) {
    throw new UnauthorizedError("Invalid refresh token");
  }

  // Reuse detection: token already revoked or flagged as reused
  if (existing.revokedAt !== null || existing.isReused) {
    const now = new Date();
    await prisma.$transaction([
      prisma.session.update({
        where: { id: existing.id },
        data: { isReused: true, reusedAt: now },
      }),
      prisma.session.updateMany({
        where: { familyId: existing.familyId, revokedAt: null },
        data: { revokedAt: now },
      }),
    ]);

    await recordAuditLog({
      actorId: existing.userId,
      requestId: opts.requestId,
      action: "REFRESH_TOKEN_REUSE_DETECTED",
      entityType: "Session",
      entityId: existing.familyId,
      ipAddress: opts.ipAddress,
      userAgent: opts.userAgent,
      metadata: { revokedFamilyId: existing.familyId },
    });

    throw new UnauthorizedError("Session compromised; please sign in again");
  }

  if (existing.expiresAt <= new Date() || existing.user.status !== "ACTIVE") {
    throw new UnauthorizedError("Refresh token expired");
  }

  const { raw: nextRefreshToken, hash: nextHash } = createRefreshToken();
  const nextExpiresAt = new Date(
    Date.now() + env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000
  );
  const now = new Date();

  const nextSession = await prisma.$transaction(async (tx) => {
    await tx.session.update({
      where: { id: existing.id },
      data: { revokedAt: now, lastUsedAt: now },
    });

    return tx.session.create({
      data: {
        userId: existing.userId,
        familyId: existing.familyId,
        refreshTokenHash: nextHash,
        deviceHash: computeDeviceHash(opts.ipAddress, opts.userAgent),
        ipAddress: opts.ipAddress,
        userAgent: opts.userAgent,
        deviceLabel: summarizeUserAgent(opts.userAgent),
        impersonatedById: existing.impersonatedById,
        expiresAt: nextExpiresAt,
      },
    });
  });

  const accessToken = await signAccessToken({
    sub: existing.user.id,
    role: existing.user.role,
    scope: "full",
    sessionId: nextSession.id,
    impersonatedById: existing.impersonatedById ?? undefined,
  });

  return {
    accessToken,
    refreshToken: nextRefreshToken,
    userId: existing.user.id,
    sessionId: nextSession.id,
  };
}

export async function listActiveSessions(userId: string) {
  return prisma.session.findMany({
    where: {
      userId,
      revokedAt: null,
      expiresAt: { gt: new Date() },
    },
    orderBy: { lastUsedAt: "desc" },
    select: {
      id: true,
      deviceLabel: true,
      ipAddress: true,
      lastUsedAt: true,
      createdAt: true,
      expiresAt: true,
      impersonatedById: true,
    },
  });
}

export async function revokeSingleSession(
  userId: string,
  sessionId: string
): Promise<void> {
  const result = await prisma.session.updateMany({
    where: { id: sessionId, userId, revokedAt: null },
    data: { revokedAt: new Date() },
  });
  if (result.count === 0) {
    throw new NotFoundError("Session not found");
  }
}

export async function revokeAllUserSessions(userId: string): Promise<void> {
  await prisma.session.updateMany({
    where: { userId, revokedAt: null },
    data: { revokedAt: new Date() },
  });
}

export async function detectAndRecordDevice(opts: {
  userId: string;
  email: string;
  ipAddress: string;
  userAgent: string;
}): Promise<{ isNewDevice: boolean }> {
  const deviceHash = computeDeviceHash(opts.ipAddress, opts.userAgent);
  const existing = await prisma.trustedDevice.findUnique({
    where: {
      userId_deviceHash: { userId: opts.userId, deviceHash },
    },
  });

  if (existing) {
    await prisma.trustedDevice.update({
      where: { id: existing.id },
      data: { lastSeenAt: new Date(), ipAddress: opts.ipAddress },
    });
    return { isNewDevice: false };
  }

  await prisma.trustedDevice.create({
    data: {
      userId: opts.userId,
      deviceHash,
      deviceLabel: summarizeUserAgent(opts.userAgent),
      ipAddress: opts.ipAddress,
      userAgent: opts.userAgent,
    },
  });

  await emitMailEvent({
    type: "NEW_DEVICE_LOGIN",
    toEmail: opts.email,
    userId: opts.userId,
    metadata: {
      ipAddress: opts.ipAddress,
      deviceLabel: summarizeUserAgent(opts.userAgent),
    },
  });

  return { isNewDevice: true };
}
