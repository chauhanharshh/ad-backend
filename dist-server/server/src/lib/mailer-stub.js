import { logger } from "./logger.js";
/**
 * Mailer stub for Step 3.
 * Step 8 will replace this with the queued, retried HTML email system.
 * Note: Never log raw verification/reset tokens in production.
 */
export async function emitMailEvent(event) {
    logger.info({
        mailerStub: true,
        eventType: event.type,
        userId: event.userId,
        toEmail: event.toEmail,
    }, `[MailerStub] Queued ${event.type} notification`);
}
