import type { Request, Response, NextFunction } from "express";
import { Role, UserStatus } from "@prisma/client";
import { prisma } from "../lib/prisma.js";
import { verifyAccessToken, type AccessTokenScope } from "../lib/tokens.js";
import {
  ForbiddenError,
  NotFoundError,
  UnauthorizedError,
} from "../utils/errors.js";

export const PRIVILEGED_ROLES: Role[] = [
  Role.SUPER_ADMIN,
  Role.ADMIN,
  Role.STAFF,
];

export const STAFF_PERMISSIONS = [
  "leads.read",
  "leads.write",
  "customers.read",
  "projects.manage",
  "tickets.read",
  "tickets.reply",
] as const;

export type StaffPermissionKey = (typeof STAFF_PERMISSIONS)[number];

export interface AuthContext {
  userId: string;
  email: string;
  role: Role;
  scope: AccessTokenScope;
  sessionId: string;
  impersonatedById?: string;
  emailVerified: boolean;
  totpEnabled: boolean;
  permissions: string[];
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

export async function authenticate(
  req: Request,
  _res: Response,
  next: NextFunction
): Promise<void> {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    return next(new UnauthorizedError("Missing bearer token"));
  }

  const token = header.slice("Bearer ".length).trim();
  if (!token) {
    return next(new UnauthorizedError("Missing bearer token"));
  }

  try {
    const payload = await verifyAccessToken(token);

    const [user, session] = await Promise.all([
      prisma.user.findUnique({
        where: { id: payload.sub },
        select: {
          id: true,
          email: true,
          role: true,
          status: true,
          emailVerifiedAt: true,
          totpEnabled: true,
          staffPermission: { select: { permissions: true } },
        },
      }),
      prisma.session.findUnique({
        where: { id: payload.sessionId },
        select: { id: true, userId: true, revokedAt: true, expiresAt: true },
      }),
    ]);

    if (!user || user.status !== UserStatus.ACTIVE) {
      return next(new UnauthorizedError("Account is inactive or unavailable"));
    }

    if (
      !session ||
      session.userId !== user.id ||
      session.revokedAt !== null ||
      session.expiresAt <= new Date()
    ) {
      return next(new UnauthorizedError("Session is invalid or revoked"));
    }

    req.auth = {
      userId: user.id,
      email: user.email,
      role: user.role,
      scope: payload.scope,
      sessionId: session.id,
      impersonatedById: payload.impersonatedById,
      emailVerified: Boolean(user.emailVerifiedAt),
      totpEnabled: user.totpEnabled,
      permissions: user.staffPermission?.permissions ?? [],
    };

    return next();
  } catch {
    return next(new UnauthorizedError("Invalid or expired access token"));
  }
}

/**
 * Requires a full session (rejects "2fa_pending" tokens).
 * Enforces mandatory 2FA for ADMIN, SUPER_ADMIN, and STAFF.
 */
export function requireFullSession(
  req: Request,
  _res: Response,
  next: NextFunction
): void {
  if (!req.auth) {
    return next(new UnauthorizedError());
  }

  if (req.auth.scope !== "full") {
    return next(
      new ForbiddenError(
        "Two-factor authentication verification required",
        "TWO_FACTOR_REQUIRED"
      )
    );
  }

  if (PRIVILEGED_ROLES.includes(req.auth.role) && !req.auth.totpEnabled) {
    return next(
      new ForbiddenError(
        "2FA enrollment is mandatory for admin and staff accounts",
        "TWO_FACTOR_ENROLLMENT_REQUIRED"
      )
    );
  }

  return next();
}

export function requireRole(...allowedRoles: Role[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.auth) {
      return next(new UnauthorizedError());
    }
    if (!allowedRoles.includes(req.auth.role)) {
      return next(new ForbiddenError("Insufficient role permissions"));
    }
    return next();
  };
}

export function requirePermission(...required: string[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.auth) {
      return next(new UnauthorizedError());
    }
    if (
      req.auth.role === Role.SUPER_ADMIN ||
      req.auth.role === Role.ADMIN
    ) {
      return next();
    }
    if (req.auth.role !== Role.STAFF) {
      return next(new ForbiddenError("Insufficient permissions"));
    }

    const hasAll = required.every((perm) =>
      req.auth!.permissions.includes(perm)
    );
    if (!hasAll) {
      return next(new ForbiddenError("Missing required staff permission"));
    }
    return next();
  };
}

export function requireVerifiedEmail(
  req: Request,
  _res: Response,
  next: NextFunction
): void {
  if (!req.auth) {
    return next(new UnauthorizedError());
  }
  if (!req.auth.emailVerified) {
    return next(
      new ForbiddenError(
        "Email verification is required to perform this action",
        "EMAIL_NOT_VERIFIED"
      )
    );
  }
  return next();
}

export function denyWhenImpersonating(
  req: Request,
  _res: Response,
  next: NextFunction
): void {
  if (req.auth?.impersonatedById) {
    return next(
      new ForbiddenError(
        "This action is not allowed during an impersonation session",
        "IMPERSONATION_RESTRICTED"
      )
    );
  }
  return next();
}

/**
 * Resource-level scoping helper to prevent IDOR.
 * Always scope customer queries by `userId: auth.userId`.
 */
export function scopeByCustomer(auth: AuthContext): { userId?: string } {
  if (auth.role === Role.CUSTOMER) {
    return { userId: auth.userId };
  }
  return {};
}

/**
 * Asserts resource ownership for CUSTOMER role; returns 404 (not 403)
 * when a customer attempts to access another customer's resource.
 */
export function assertResourceVisible(
  auth: AuthContext,
  ownerUserId: string
): void {
  if (auth.role === Role.CUSTOMER && ownerUserId !== auth.userId) {
    throw new NotFoundError("Resource not found");
  }
}
