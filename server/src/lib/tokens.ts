import { SignJWT, jwtVerify } from "jose";
import type { CookieOptions } from "express";
import type { Role } from "@prisma/client";
import { getEnv } from "../config/env.js";
import { generateSecureToken, sha256Hex } from "./crypto.js";

/**
 * Token Design Justification:
 * - Access tokens are short-lived signed JWTs (15m) verified statelessly via HS256.
 *   Short TTL limits blast radius while carrying `scope` ("full" | "2fa_pending"),
 *   `sessionId`, `role`, and optional `impersonatedById`.
 * - Refresh tokens are opaque 256-bit CSPRNG strings stored as SHA-256 hashes in DB
 *   with `familyId` rotation & reuse detection, delivered only in HttpOnly cookies.
 */
export type AccessTokenScope = "full" | "2fa_pending";

export interface AccessTokenPayload {
  sub: string;
  role: Role;
  scope: AccessTokenScope;
  sessionId: string;
  impersonatedById?: string;
}

export const REFRESH_COOKIE_NAME = "ava_refresh";
export const CSRF_COOKIE_NAME = "ava_csrf";

function getJwtSecretBytes(): Uint8Array {
  return new TextEncoder().encode(getEnv().JWT_ACCESS_SECRET);
}

export async function signAccessToken(
  payload: AccessTokenPayload,
  expiresInOverride?: string
): Promise<string> {
  const env = getEnv();
  const ttl =
    expiresInOverride ??
    (payload.scope === "2fa_pending" ? "10m" : env.JWT_ACCESS_EXPIRES_IN);

  return new SignJWT({
    role: payload.role,
    scope: payload.scope,
    sessionId: payload.sessionId,
    ...(payload.impersonatedById
      ? { impersonatedById: payload.impersonatedById }
      : {}),
  })
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(payload.sub)
    .setIssuedAt()
    .setIssuer("avaialable.com")
    .setAudience("avaialable-platform")
    .setExpirationTime(ttl)
    .sign(getJwtSecretBytes());
}

export async function verifyAccessToken(
  token: string
): Promise<AccessTokenPayload> {
  const { payload } = await jwtVerify(token, getJwtSecretBytes(), {
    issuer: "avaialable.com",
    audience: "avaialable-platform",
  });

  if (
    typeof payload.sub !== "string" ||
    typeof payload.role !== "string" ||
    typeof payload.scope !== "string" ||
    typeof payload.sessionId !== "string"
  ) {
    throw new Error("Malformed access token claims");
  }

  return {
    sub: payload.sub,
    role: payload.role as Role,
    scope: payload.scope as AccessTokenScope,
    sessionId: payload.sessionId,
    impersonatedById:
      typeof payload.impersonatedById === "string"
        ? payload.impersonatedById
        : undefined,
  };
}

export function createRefreshToken(): { raw: string; hash: string } {
  const raw = generateSecureToken(32);
  const hash = sha256Hex(raw);
  return { raw, hash };
}

export function getRefreshCookieOptions(): CookieOptions {
  const env = getEnv();
  const isProd = env.NODE_ENV === "production";
  return {
    httpOnly: true,
    secure: isProd,
    sameSite: "lax",
    path: "/api/v1/auth",
    maxAge: env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000,
    ...(env.COOKIE_DOMAIN ? { domain: env.COOKIE_DOMAIN } : {}),
  };
}

export function getCsrfCookieOptions(): CookieOptions {
  const env = getEnv();
  const isProd = env.NODE_ENV === "production";
  return {
    httpOnly: false, // Readable by frontend JS to echo in X-CSRF-Token header
    secure: isProd,
    sameSite: "lax",
    path: "/",
    maxAge: env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000,
    ...(env.COOKIE_DOMAIN ? { domain: env.COOKIE_DOMAIN } : {}),
  };
}
