import { logger } from "./logger.js";

export type MailerEventType =
  | "EMAIL_VERIFICATION"
  | "PASSWORD_RESET"
  | "NEW_DEVICE_LOGIN"
  | "ACCOUNT_LOCKED"
  | "TWO_FACTOR_CHANGED"
  | "PASSWORD_CHANGED";

export interface MailerEvent {
  type: MailerEventType;
  toEmail: string;
  userId?: string;
  metadata?: Record<string, unknown>;
}

/**
 * Mailer stub for Step 3.
 * Step 8 will replace this with the queued, retried HTML email system.
 * Note: Never log raw verification/reset tokens in production.
 */
export async function emitMailEvent(event: MailerEvent): Promise<void> {
  logger.info(
    {
      mailerStub: true,
      eventType: event.type,
      userId: event.userId,
      toEmail: event.toEmail,
    },
    `[MailerStub] Queued ${event.type} notification`
  );
}
