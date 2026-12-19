import { z } from "zod";

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  HOST: z.string().default("127.0.0.1"),
  PORT: z.coerce.number().int().positive().default(5009),
  FRONTEND_URL: z.string().url().optional().default(""),
  APP_URL: z.string().url().optional().default(""),
  API_URL: z.string().url().default("https://api.avaialable.com"),
  CORS_ORIGINS: z.string().optional().default(""),
  TRUST_PROXY: z.coerce.number().int().min(0).default(1),

  DATABASE_URL: z.string().min(1, "DATABASE_URL is required"),
  REDIS_URL: z.string().optional().default(""),

  JWT_ACCESS_SECRET: z
    .string()
    .min(32, "JWT_ACCESS_SECRET must be at least 32 characters"),
  JWT_ACCESS_EXPIRES_IN: z.string().default("15m"),
  REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().positive().default(30),
  COOKIE_DOMAIN: z.string().optional().default(""),

  PII_CURRENT_KEY_VERSION: z.string().min(1).default("v1"),

  LOGIN_MAX_ATTEMPTS: z.coerce.number().int().positive().default(5),
  LOGIN_LOCKOUT_MINUTES: z.coerce.number().int().positive().default(15),
  ENABLE_HIBP_CHECK: z
    .string()
    .optional()
    .default("true")
    .transform((v) => v !== "false"),

  TURNSTILE_SECRET_KEY: z.string().optional().default(""),
  GOOGLE_CLIENT_ID: z.string().optional().default(""),
  GOOGLE_CLIENT_SECRET: z.string().optional().default(""),
  GOOGLE_REDIRECT_URI: z.string().optional().default(""),
});

export type AppEnv = z.infer<typeof envSchema> & {
  piiKeys: Record<string, Buffer>;
  corsOriginList: string[];
};

function loadPiiKeys(currentVersion: string): Record<string, Buffer> {
  const keys: Record<string, Buffer> = {};
  for (const [envKey, envVal] of Object.entries(process.env)) {
    if (envKey.startsWith("PII_ENCRYPTION_KEY_") && envVal) {
      const version = envKey.replace("PII_ENCRYPTION_KEY_", "");
      const buf = Buffer.from(envVal.trim(), "hex");
      if (buf.length !== 32) {
        throw new Error(
          `${envKey} must be a 64-character hex string (32 bytes for AES-256-GCM)`
        );
      }
      keys[version] = buf;
    }
  }

  if (!keys[currentVersion]) {
    throw new Error(
      `Missing PII_ENCRYPTION_KEY_${currentVersion} for PII_CURRENT_KEY_VERSION=${currentVersion}`
    );
  }
  return keys;
}

export function loadEnv(): AppEnv {
  const parsed = envSchema.safeParse(process.env);
  if (!parsed.success) {
    const formatted = parsed.error.issues
      .map((i) => `${i.path.join(".")}: ${i.message}`)
      .join("; ");
    throw new Error(`Invalid environment configuration: ${formatted}`);
  }

  const piiKeys = loadPiiKeys(parsed.data.PII_CURRENT_KEY_VERSION);

  const resolvedAppUrl =
    parsed.data.FRONTEND_URL ||
    parsed.data.APP_URL ||
    (parsed.data.NODE_ENV === "production" ? "" : "http://localhost:5173");

  const rawCors = parsed.data.CORS_ORIGINS
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);

  const corsOriginSet = new Set<string>(rawCors);
  if (resolvedAppUrl) {
    corsOriginSet.add(resolvedAppUrl);
  }
  const corsOriginList = Array.from(corsOriginSet);

  if (parsed.data.NODE_ENV === "production" && corsOriginList.length === 0) {
    throw new Error(
      "In production, FRONTEND_URL or CORS_ORIGINS must be explicitly configured"
    );
  }

  return {
    ...parsed.data,
    APP_URL: resolvedAppUrl,
    piiKeys,
    corsOriginList,
  };
}

let cachedEnv: AppEnv | null = null;

export function getEnv(): AppEnv {
  if (!cachedEnv) {
    cachedEnv = loadEnv();
  }
  return cachedEnv;
}

/** Reset cached env (used in tests) */
export function resetEnvCache(): void {
  cachedEnv = null;
}
