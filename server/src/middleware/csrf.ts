import type { Request, Response, NextFunction } from "express";
import { CSRF_COOKIE_NAME } from "../lib/tokens.js";
import { safeCompare } from "../lib/crypto.js";
import { ForbiddenError } from "../utils/errors.js";

/**
 * CSRF Protection (Double-Submit Cookie Pattern):
 * - Why: Refresh tokens are stored in an HttpOnly SameSite=Lax cookie. While SameSite=Lax
 *   blocks most cross-site POSTs, double-submit verification ensures any cookie-authenticated
 *   state-changing endpoint (refresh, logout, logout-all) requires a matching `X-CSRF-Token`
 *   header that a third-party origin cannot read due to Same-Origin Policy.
 */
export function requireCsrf(
  req: Request,
  _res: Response,
  next: NextFunction
): void {
  const cookieToken = req.cookies?.[CSRF_COOKIE_NAME];
  const headerToken = req.headers["x-csrf-token"];

  if (
    typeof cookieToken !== "string" ||
    typeof headerToken !== "string" ||
    !cookieToken ||
    !safeCompare(cookieToken, headerToken)
  ) {
    return next(new ForbiddenError("Invalid or missing CSRF token", "CSRF_FAILED"));
  }
  return next();
}
