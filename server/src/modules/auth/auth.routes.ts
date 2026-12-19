import { Router, type Request, type Response, type NextFunction } from "express";
import { getEnv } from "../../config/env.js";
import { generateSecureToken } from "../../lib/crypto.js";
import { emitMailEvent } from "../../lib/mailer-stub.js";
import {
  CSRF_COOKIE_NAME,
  getCsrfCookieOptions,
  getRefreshCookieOptions,
  REFRESH_COOKIE_NAME,
} from "../../lib/tokens.js";
import { requireTurnstile } from "../../lib/turnstile.js";
import {
  authenticate,
  denyWhenImpersonating,
  PRIVILEGED_ROLES,
  requireFullSession,
} from "../../middleware/auth.js";
import { requireCsrf } from "../../middleware/csrf.js";
import {
  rateLimitByIp,
  rateLimitByIpAndEmail,
} from "../../middleware/rateLimit.js";
import { UnauthorizedError } from "../../utils/errors.js";
import { recordAuditLog } from "../audit/audit.service.js";
import {
  changePasswordSchema,
  forgotPasswordSchema,
  login2faSchema,
  loginSchema,
  resendVerificationSchema,
  resetPasswordSchema,
  signupSchema,
  totpCodeSchema,
  totpDisableSchema,
  verifyEmailSchema,
} from "./auth.schemas.js";
import {
  changePassword,
  complete2FALogin,
  loginWithPassword,
  requestPasswordReset,
  resendVerificationEmail,
  resetPasswordWithToken,
  signupCustomer,
  verifyEmailToken,
} from "./auth.service.js";
import {
  createGoogleAuthUrl,
  handleGoogleCallback,
  OAUTH_STATE_COOKIE,
} from "./google-oauth.service.js";
import {
  createSessionFamily,
  detectAndRecordDevice,
  revokeAllUserSessions,
  revokeSingleSession,
  rotateRefreshSession,
} from "./session.service.js";
import {
  beginTotpEnrollment,
  disableTotp,
  regenerateBackupCodes,
  verifyAndEnableTotp,
} from "./totp.service.js";

const router = Router();

function getMeta(req: Request) {
  return {
    ipAddress: req.ip || "unknown",
    userAgent: req.get("user-agent") || "unknown",
    requestId: req.requestId,
  };
}

function setAuthCookies(res: Response, refreshToken: string): void {
  res.cookie(REFRESH_COOKIE_NAME, refreshToken, getRefreshCookieOptions());
  res.cookie(CSRF_COOKIE_NAME, generateSecureToken(24), getCsrfCookieOptions());
}

function clearAuthCookies(res: Response): void {
  res.clearCookie(REFRESH_COOKIE_NAME, { path: "/api/v1/auth" });
  res.clearCookie(CSRF_COOKIE_NAME, { path: "/" });
}

// POST /api/v1/auth/signup
router.post(
  "/signup",
  rateLimitByIpAndEmail({
    keyPrefix: "signup",
    ipPoints: 10,
    accountPoints: 5,
    duration: 900,
  }),
  requireTurnstile(),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const input = signupSchema.parse(req.body);
      const result = await signupCustomer(input, getMeta(req));
      res.status(201).json(result);
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/verify-email
router.post(
  "/verify-email",
  rateLimitByIp({ keyPrefix: "verify-email", points: 20, duration: 900 }),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { token } = verifyEmailSchema.parse(req.body);
      await verifyEmailToken(token, getMeta(req));
      res.json({ message: "Email verified successfully" });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/resend-verification
router.post(
  "/resend-verification",
  rateLimitByIpAndEmail({
    keyPrefix: "resend-verify",
    ipPoints: 10,
    accountPoints: 3,
    duration: 900,
  }),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { email } = resendVerificationSchema.parse(req.body);
      const result = await resendVerificationEmail(email);
      res.json(result);
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/login
router.post(
  "/login",
  rateLimitByIpAndEmail({
    keyPrefix: "login",
    ipPoints: 20,
    accountPoints: 10,
    duration: 900,
  }),
  requireTurnstile(),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const input = loginSchema.parse(req.body);
      const result = await loginWithPassword(input, getMeta(req));
      setAuthCookies(res, result.refreshToken);
      res.json({
        accessToken: result.accessToken,
        requires2FA: result.requires2FA,
        requires2FAEnrollment: result.requires2FAEnrollment,
        user: result.user,
      });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/login/2fa
router.post(
  "/login/2fa",
  authenticate,
  rateLimitByIp({ keyPrefix: "login-2fa", points: 10, duration: 300 }),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { code, isBackupCode } = login2faSchema.parse(req.body);
      const auth = req.auth!;
      const result = await complete2FALogin(
        {
          userId: auth.userId,
          email: auth.email,
          role: auth.role,
          currentSessionId: auth.sessionId,
          code,
          isBackupCode,
        },
        getMeta(req)
      );
      setAuthCookies(res, result.refreshToken);
      res.json({ accessToken: result.accessToken });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/refresh
router.post(
  "/refresh",
  rateLimitByIp({ keyPrefix: "refresh", points: 30, duration: 300 }),
  requireCsrf,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const rawRefreshToken = req.cookies?.[REFRESH_COOKIE_NAME];
      if (typeof rawRefreshToken !== "string" || !rawRefreshToken) {
        throw new UnauthorizedError("Missing refresh token");
      }
      const rotated = await rotateRefreshSession({
        rawRefreshToken,
        ...getMeta(req),
      });
      setAuthCookies(res, rotated.refreshToken);
      res.json({ accessToken: rotated.accessToken });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/logout
router.post(
  "/logout",
  authenticate,
  requireCsrf,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const auth = req.auth!;
      await revokeSingleSession(auth.userId, auth.sessionId);
      clearAuthCookies(res);
      await recordAuditLog({
        actorId: auth.userId,
        impersonatedById: auth.impersonatedById,
        action: "LOGOUT",
        entityType: "Session",
        entityId: auth.sessionId,
        ...getMeta(req),
      });
      res.json({ message: "Logged out" });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/logout-all
router.post(
  "/logout-all",
  authenticate,
  requireFullSession,
  requireCsrf,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const auth = req.auth!;
      await revokeAllUserSessions(auth.userId);
      clearAuthCookies(res);
      await recordAuditLog({
        actorId: auth.userId,
        action: "LOGOUT_ALL_DEVICES",
        entityType: "User",
        entityId: auth.userId,
        ...getMeta(req),
      });
      res.json({ message: "Logged out from all devices" });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/forgot-password
router.post(
  "/forgot-password",
  rateLimitByIpAndEmail({
    keyPrefix: "forgot-pw",
    ipPoints: 10,
    accountPoints: 3,
    duration: 900,
  }),
  requireTurnstile(),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { email } = forgotPasswordSchema.parse(req.body);
      const result = await requestPasswordReset(email, getMeta(req));
      res.json(result);
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/reset-password
router.post(
  "/reset-password",
  rateLimitByIp({ keyPrefix: "reset-pw", points: 10, duration: 900 }),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { token, newPassword } = resetPasswordSchema.parse(req.body);
      await resetPasswordWithToken(token, newPassword, getMeta(req));
      clearAuthCookies(res);
      res.json({ message: "Password reset successful. Please sign in." });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/change-password
router.post(
  "/change-password",
  authenticate,
  requireFullSession,
  denyWhenImpersonating,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { currentPassword, newPassword } = changePasswordSchema.parse(req.body);
      const auth = req.auth!;
      await changePassword(
        auth.userId,
        auth.email,
        currentPassword,
        newPassword,
        getMeta(req)
      );
      clearAuthCookies(res);
      res.json({ message: "Password changed. Please sign in again." });
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/v1/auth/2fa/enroll (accessible with 2fa_pending so mandatory 2FA roles can enroll)
router.get(
  "/2fa/enroll",
  authenticate,
  denyWhenImpersonating,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const auth = req.auth!;
      const enrollment = await beginTotpEnrollment(auth.userId, auth.email);
      res.json(enrollment);
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/2fa/verify
router.post(
  "/2fa/verify",
  authenticate,
  denyWhenImpersonating,
  rateLimitByIp({ keyPrefix: "2fa-verify", points: 10, duration: 300 }),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { code } = totpCodeSchema.parse(req.body);
      const auth = req.auth!;
      const { backupCodes } = await verifyAndEnableTotp(auth.userId, code);

      await emitMailEvent({
        type: "TWO_FACTOR_CHANGED",
        toEmail: auth.email,
        userId: auth.userId,
        metadata: { enabled: true },
      });

      await recordAuditLog({
        actorId: auth.userId,
        action: "TWO_FACTOR_ENABLED",
        entityType: "User",
        entityId: auth.userId,
        ...getMeta(req),
      });

      // Upgrade 2fa_pending session to full session on enrollment completion
      let accessToken: string | undefined;
      if (auth.scope === "2fa_pending") {
        await revokeSingleSession(auth.userId, auth.sessionId);
        const fullSession = await createSessionFamily({
          userId: auth.userId,
          role: auth.role,
          scope: "full",
          ...getMeta(req),
        });
        setAuthCookies(res, fullSession.refreshToken);
        accessToken = fullSession.accessToken;
      }

      res.json({
        enabled: true,
        backupCodes,
        ...(accessToken ? { accessToken } : {}),
      });
    } catch (err) {
      next(err);
    }
  }
);

// DELETE /api/v1/auth/2fa/disable
router.delete(
  "/2fa/disable",
  authenticate,
  requireFullSession,
  denyWhenImpersonating,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { password, code } = totpDisableSchema.parse(req.body);
      const auth = req.auth!;
      await disableTotp(auth.userId, auth.role, password, code);

      await emitMailEvent({
        type: "TWO_FACTOR_CHANGED",
        toEmail: auth.email,
        userId: auth.userId,
        metadata: { enabled: false },
      });

      await recordAuditLog({
        actorId: auth.userId,
        action: "TWO_FACTOR_DISABLED",
        entityType: "User",
        entityId: auth.userId,
        ...getMeta(req),
      });

      res.json({ enabled: false });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/auth/2fa/regenerate-backup-codes
router.post(
  "/2fa/regenerate-backup-codes",
  authenticate,
  requireFullSession,
  denyWhenImpersonating,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { code } = totpCodeSchema.parse(req.body);
      const auth = req.auth!;
      const backupCodes = await regenerateBackupCodes(auth.userId, code);

      await recordAuditLog({
        actorId: auth.userId,
        action: "TWO_FACTOR_BACKUP_REGENERATED",
        entityType: "User",
        entityId: auth.userId,
        ...getMeta(req),
      });

      res.json({ backupCodes });
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/v1/auth/oauth/google
router.get(
  "/oauth/google",
  async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const env = getEnv();
      const { url, signedStateCookie } = await createGoogleAuthUrl();
      res.cookie(OAUTH_STATE_COOKIE, signedStateCookie, {
        httpOnly: true,
        secure: env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: 10 * 60 * 1000,
        path: "/api/v1/auth/oauth/google",
      });
      res.redirect(url);
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/v1/auth/oauth/google/callback
router.get(
  "/oauth/google/callback",
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const code = typeof req.query.code === "string" ? req.query.code : "";
      const state = typeof req.query.state === "string" ? req.query.state : "";
      const signedStateCookie = req.cookies?.[OAUTH_STATE_COOKIE] as
        | string
        | undefined;

      res.clearCookie(OAUTH_STATE_COOKIE, {
        path: "/api/v1/auth/oauth/google",
      });

      if (!code || !state) {
        throw new UnauthorizedError("Missing Google OAuth code or state");
      }

      const user = await handleGoogleCallback({
        code,
        state,
        signedStateCookie,
      });

      const isPrivileged = PRIVILEGED_ROLES.includes(user.role);
      const needs2fa = user.totpEnabled || isPrivileged;
      const session = await createSessionFamily({
        userId: user.id,
        role: user.role,
        scope: needs2fa ? "2fa_pending" : "full",
        ...getMeta(req),
      });

      if (!needs2fa) {
        await detectAndRecordDevice({
          userId: user.id,
          email: user.email,
          ...getMeta(req),
        });
      }

      await recordAuditLog({
        actorId: user.id,
        action: "OAUTH_GOOGLE_LOGIN",
        entityType: "User",
        entityId: user.id,
        ...getMeta(req),
      });

      setAuthCookies(res, session.refreshToken);
      const env = getEnv();
      const target = needs2fa ? `${env.APP_URL}/login?step=2fa` : `${env.APP_URL}/app`;
      res.redirect(target);
    } catch (err) {
      next(err);
    }
  }
);

export default router;
