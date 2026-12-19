import { getEnv } from "./config/env.js";
import { logger } from "./lib/logger.js";
import { prisma } from "./lib/prisma.js";
import { createApp } from "./app.js";
const env = getEnv();
const app = createApp();
const server = app.listen(env.PORT, env.HOST, () => {
    logger.info({ host: env.HOST, port: env.PORT, env: env.NODE_ENV }, "AD API listening");
});
let isShuttingDown = false;
async function shutdown(signal) {
    if (isShuttingDown)
        return;
    isShuttingDown = true;
    logger.info({ signal }, "Graceful shutdown initiated");
    const forceExitTimer = setTimeout(() => {
        logger.error("Forced shutdown after timeout");
        process.exit(1);
    }, 10_000);
    forceExitTimer.unref();
    server.close(async (err) => {
        if (err) {
            logger.error({ err }, "Error closing HTTP server");
        }
        try {
            await prisma.$disconnect();
            logger.info("Database connections closed");
            process.exit(err ? 1 : 0);
        }
        catch (dbErr) {
            logger.error({ err: dbErr }, "Error disconnecting Prisma");
            process.exit(1);
        }
    });
}
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
