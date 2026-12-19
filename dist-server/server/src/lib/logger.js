import pino from "pino";
const isTest = process.env.NODE_ENV === "test";
export const logger = pino({
    level: isTest ? "silent" : process.env.LOG_LEVEL || "info",
    redact: {
        paths: [
            "req.headers.authorization",
            "req.headers.cookie",
            "res.headers['set-cookie']",
            "password",
            "passwordHash",
            "newPassword",
            "currentPassword",
            "token",
            "refreshToken",
            "accessToken",
            "totpSecret",
            "code",
            "*.password",
            "*.token",
            "*.refreshToken",
            "*.secret",
            "*.cookie",
        ],
        censor: "[REDACTED]",
    },
});
