import type { Request, Response, NextFunction } from "express";
import { getEnv } from "../config/env.js";
import { logger } from "./logger.js";
import { BadRequestError } from "../utils/errors.js";

interface TurnstileVerifyResponse {
  success: boolean;
  "error-codes"?: string[];
}

export async function verifyTurnstileToken(
  token: string | undefined,
  remoteIp?: string
): Promise<boolean> {
  const env = getEnv();
  // If TURNSTILE_SECRET_KEY is not configured (e.g. local dev / test), skip verification
  if (!env.TURNSTILE_SECRET_KEY) {
    return true;
  }

  if (!token) {
    return false;
  }

  try {
    const body = new URLSearchParams({
      secret: env.TURNSTILE_SECRET_KEY,
      response: token,
      ...(remoteIp ? { remoteip: remoteIp } : {}),
    });

    const res = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      }
    );

    if (!res.ok) {
      logger.warn({ status: res.status }, "Turnstile API non-200");
      return false;
    }

    const data = (await res.json()) as TurnstileVerifyResponse;
    return data.success === true;
  } catch (err) {
    logger.warn({ err }, "Turnstile verification error");
    return false;
  }
}

/**
 * Reusable Express middleware for Cloudflare Turnstile verification.
 * Reads token from `req.body.turnstileToken` or `cf-turnstile-response` header/body.
 */
export function requireTurnstile() {
  return async (req: Request, _res: Response, next: NextFunction) => {
    const env = getEnv();
    if (!env.TURNSTILE_SECRET_KEY) {
      return next();
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const token =
      (typeof body.turnstileToken === "string" ? body.turnstileToken : undefined) ??
      (typeof body["cf-turnstile-response"] === "string"
        ? body["cf-turnstile-response"]
        : undefined) ??
      (typeof req.headers["x-turnstile-token"] === "string"
        ? req.headers["x-turnstile-token"]
        : undefined);

    const ok = await verifyTurnstileToken(token, req.ip);
    if (!ok) {
      return next(new BadRequestError("CAPTCHA verification failed"));
    }
    return next();
  };
}
