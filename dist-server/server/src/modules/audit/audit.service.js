import { prisma } from "../../lib/prisma.js";
import { logger } from "../../lib/logger.js";
/**
 * Append-only audit log service.
 * Never logs secrets, passwords, raw tokens, or OTPs.
 */
export async function recordAuditLog(input) {
    try {
        await prisma.auditLog.create({
            data: {
                actorId: input.actorId ?? null,
                impersonatedById: input.impersonatedById ?? null,
                requestId: input.requestId ?? null,
                action: input.action,
                entityType: input.entityType,
                entityId: input.entityId ?? null,
                ipAddress: input.ipAddress ?? null,
                userAgent: input.userAgent ?? null,
                metadata: input.metadata ?? undefined,
            },
        });
    }
    catch (err) {
        logger.error({ err, action: input.action, entityType: input.entityType }, "Failed to write audit log");
    }
}
