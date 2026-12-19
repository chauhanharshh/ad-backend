import express from "express";
import helmet from "helmet";
import cors from "cors";
import cookieParser from "cookie-parser";
import { pinoHttp } from "pino-http";
import { getEnv } from "./config/env.js";
import { logger } from "./lib/logger.js";
import { requestIdMiddleware } from "./middleware/requestId.js";
import { errorHandler } from "./middleware/errorHandler.js";
import authRoutes from "./modules/auth/auth.routes.js";
import usersRoutes from "./modules/users/users.routes.js";
export function createApp() {
    const env = getEnv();
    const app = express();
    app.set("trust proxy", env.TRUST_PROXY);
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(helmet({
        contentSecurityPolicy: {
            directives: {
                defaultSrc: ["'self'"],
                scriptSrc: ["'self'", "https://challenges.cloudflare.com"],
                frameSrc: ["'self'", "https://challenges.cloudflare.com"],
                imgSrc: ["'self'", "data:"],
                connectSrc: ["'self'"],
            },
        },
        crossOriginEmbedderPolicy: false,
    }));
    app.use(cors({
        origin: (origin, callback) => {
            // Allow same-origin / non-browser requests (no Origin header)
            if (!origin || env.corsOriginList.includes(origin)) {
                return callback(null, true);
            }
            return callback(new Error("CORS origin not allowed"));
        },
        credentials: true,
        methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allowedHeaders: [
            "Content-Type",
            "Authorization",
            "X-CSRF-Token",
            "X-Request-Id",
            "X-Turnstile-Token",
        ],
    }));
    app.use(express.json({ limit: "256kb" }));
    app.use(express.urlencoded({ extended: false, limit: "64kb" }));
    app.use(cookieParser());
    app.use(pinoHttp({
        logger,
        customProps: (req) => ({ requestId: req.requestId }),
    }));
    app.get("/health", (_req, res) => {
        res.json({ status: "ok", service: "ad-api" });
    });
    app.get("/api/v1/health", (_req, res) => {
        res.json({ status: "ok", service: "ad-api" });
    });
    app.use("/api/v1/auth", authRoutes);
    app.use("/api/v1/me", usersRoutes);
    app.use(errorHandler);
    return app;
}
