import type { Request, Response, NextFunction } from "express";
import {
  RateLimiterMemory,
  RateLimiterRedis,
  type RateLimiterAbstract,
} from "rate-limiter-flexible";
import { Redis } from "ioredis";
import { getEnv } from "../config/env.js";
import { logger } from "../lib/logger.js";
import { TooManyRequestsError } from "../utils/errors.js";

let redisClient: Redis | null = null;

function getRedisClient(): Redis | null {
  if (redisClient) return redisClient;
  const env = getEnv();
  if (!env.REDIS_URL) return null;

  try {
    redisClient = new Redis(env.REDIS_URL, {
      enableOfflineQueue: false,
      maxRetriesPerRequest: 1,
    });
    redisClient.on("error", (err) => {
      logger.warn({ err }, "Redis rate-limiter connection error");
    });
    return redisClient;
  } catch (err) {
    logger.warn({ err }, "Failed to initialize Redis; using in-memory rate limiter");
    return null;
  }
}

export function createRateLimiter(opts: {
  keyPrefix: string;
  points: number;
  duration: number; // seconds
}): RateLimiterAbstract {
  const redis = getRedisClient();
  if (redis) {
    return new RateLimiterRedis({
      storeClient: redis,
      keyPrefix: `rl:${opts.keyPrefix}`,
      points: opts.points,
      duration: opts.duration,
      insuranceLimiter: new RateLimiterMemory({
        keyPrefix: `rl:ins:${opts.keyPrefix}`,
        points: opts.points,
        duration: opts.duration,
      }),
    });
  }
  return new RateLimiterMemory({
    keyPrefix: `rl:${opts.keyPrefix}`,
    points: opts.points,
    duration: opts.duration,
  });
}

export function rateLimitByIp(opts: {
  keyPrefix: string;
  points: number;
  duration: number;
}) {
  const limiter = createRateLimiter(opts);
  return async (req: Request, _res: Response, next: NextFunction) => {
    const key = req.ip || "unknown";
    try {
      await limiter.consume(key);
      return next();
    } catch {
      return next(new TooManyRequestsError());
    }
  };
}

export function rateLimitByIpAndEmail(opts: {
  keyPrefix: string;
  ipPoints: number;
  accountPoints: number;
  duration: number;
}) {
  const ipLimiter = createRateLimiter({
    keyPrefix: `${opts.keyPrefix}:ip`,
    points: opts.ipPoints,
    duration: opts.duration,
  });
  const accountLimiter = createRateLimiter({
    keyPrefix: `${opts.keyPrefix}:acct`,
    points: opts.accountPoints,
    duration: opts.duration,
  });

  return async (req: Request, _res: Response, next: NextFunction) => {
    const ip = req.ip || "unknown";
    const body = (req.body ?? {}) as Record<string, unknown>;
    const email =
      typeof body.email === "string" ? body.email.trim().toLowerCase() : "";

    try {
      await ipLimiter.consume(ip);
      if (email) {
        await accountLimiter.consume(email);
      }
      return next();
    } catch {
      return next(new TooManyRequestsError());
    }
  };
}
