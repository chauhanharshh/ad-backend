import { Router } from "express";
import { Role, UserStatus } from "@prisma/client";
import { decryptUserPii, prisma } from "../../lib/prisma.js";
import { assertResourceVisible, authenticate, denyWhenImpersonating, requireFullSession, requirePermission, requireRole, scopeByCustomer, } from "../../middleware/auth.js";
import { ForbiddenError, NotFoundError } from "../../utils/errors.js";
import { recordAuditLog } from "../audit/audit.service.js";
import { impersonateSchema } from "../auth/auth.schemas.js";
import { createSessionFamily, listActiveSessions, revokeSingleSession, } from "../auth/session.service.js";
const router = Router();
// GET /api/v1/me
router.get("/", authenticate, requireFullSession, async (req, res, next) => {
    try {
        const auth = req.auth;
        const user = await prisma.user.findUnique({
            where: { id: auth.userId },
            select: {
                id: true,
                email: true,
                name: true,
                companyName: true,
                role: true,
                status: true,
                emailVerifiedAt: true,
                totpEnabled: true,
                phoneEncrypted: true,
                gstinEncrypted: true,
                billingAddressEncrypted: true,
                createdAt: true,
                staffPermission: { select: { permissions: true } },
            },
        });
        if (!user) {
            throw new NotFoundError("User not found");
        }
        const pii = decryptUserPii(user);
        res.json({
            id: user.id,
            email: user.email,
            name: user.name,
            companyName: user.companyName,
            role: user.role,
            emailVerified: Boolean(user.emailVerifiedAt),
            totpEnabled: user.totpEnabled,
            permissions: user.staffPermission?.permissions ?? [],
            phone: pii.phone,
            gstin: pii.gstin,
            billingAddress: pii.billingAddress,
            impersonation: auth.impersonatedById
                ? { active: true, impersonatedById: auth.impersonatedById }
                : { active: false },
            createdAt: user.createdAt,
        });
    }
    catch (err) {
        next(err);
    }
});
// GET /api/v1/me/sessions
router.get("/sessions", authenticate, requireFullSession, async (req, res, next) => {
    try {
        const sessions = await listActiveSessions(req.auth.userId);
        res.json({
            currentSessionId: req.auth.sessionId,
            sessions,
        });
    }
    catch (err) {
        next(err);
    }
});
// DELETE /api/v1/me/sessions/:id
router.delete("/sessions/:id", authenticate, requireFullSession, async (req, res, next) => {
    try {
        const sessionId = String(req.params.id);
        await revokeSingleSession(req.auth.userId, sessionId);
        await recordAuditLog({
            actorId: req.auth.userId,
            requestId: req.requestId,
            action: "SESSION_REVOKED",
            entityType: "Session",
            entityId: sessionId,
            ipAddress: req.ip || "unknown",
            userAgent: req.get("user-agent") || "unknown",
        });
        res.json({ message: "Session revoked" });
    }
    catch (err) {
        next(err);
    }
});
// Example IDOR-protected resource scoping: GET /api/v1/me/tickets
router.get("/tickets", authenticate, requireFullSession, async (req, res, next) => {
    try {
        const where = scopeByCustomer(req.auth);
        const tickets = await prisma.supportTicket.findMany({
            where,
            orderBy: { createdAt: "desc" },
            take: 50,
        });
        res.json({ tickets });
    }
    catch (err) {
        next(err);
    }
});
// Example IDOR-protected single resource: GET /api/v1/me/tickets/:id (returns 404 if owned by another customer)
router.get("/tickets/:id", authenticate, requireFullSession, async (req, res, next) => {
    try {
        const ticket = await prisma.supportTicket.findUnique({
            where: { id: String(req.params.id) },
        });
        if (!ticket) {
            throw new NotFoundError("Resource not found");
        }
        assertResourceVisible(req.auth, ticket.userId);
        res.json({ ticket });
    }
    catch (err) {
        next(err);
    }
});
// POST /api/v1/me/impersonate (ADMIN / SUPER_ADMIN only; cannot impersonate SUPER_ADMIN)
router.post("/impersonate", authenticate, requireFullSession, requireRole(Role.SUPER_ADMIN, Role.ADMIN), denyWhenImpersonating, async (req, res, next) => {
    try {
        const { targetUserId, reason } = impersonateSchema.parse(req.body);
        const actor = req.auth;
        const target = await prisma.user.findUnique({
            where: { id: targetUserId },
            select: { id: true, role: true, status: true, email: true, name: true },
        });
        if (!target || target.status !== UserStatus.ACTIVE) {
            throw new NotFoundError("Target user not found");
        }
        if (target.role === Role.SUPER_ADMIN) {
            throw new ForbiddenError("Cannot impersonate a SUPER_ADMIN account");
        }
        const impSession = await createSessionFamily({
            userId: target.id,
            role: target.role,
            scope: "full",
            ipAddress: req.ip || "unknown",
            userAgent: req.get("user-agent") || "unknown",
            impersonatedById: actor.userId,
            ttlDaysOverride: 1,
        });
        await recordAuditLog({
            actorId: target.id,
            impersonatedById: actor.userId,
            requestId: req.requestId,
            action: "IMPERSONATION_STARTED",
            entityType: "User",
            entityId: target.id,
            ipAddress: req.ip || "unknown",
            userAgent: req.get("user-agent") || "unknown",
            metadata: { reason: reason ?? null },
        });
        res.json({
            accessToken: impSession.accessToken,
            impersonating: {
                id: target.id,
                email: target.email,
                name: target.name,
                role: target.role,
            },
        });
    }
    catch (err) {
        next(err);
    }
});
// POST /api/v1/me/impersonate/stop
router.post("/impersonate/stop", authenticate, async (req, res, next) => {
    try {
        const auth = req.auth;
        if (!auth.impersonatedById) {
            throw new ForbiddenError("Not in an impersonation session");
        }
        await revokeSingleSession(auth.userId, auth.sessionId);
        await recordAuditLog({
            actorId: auth.userId,
            impersonatedById: auth.impersonatedById,
            requestId: req.requestId,
            action: "IMPERSONATION_STOPPED",
            entityType: "User",
            entityId: auth.userId,
            ipAddress: req.ip || "unknown",
            userAgent: req.get("user-agent") || "unknown",
        });
        res.json({ message: "Impersonation ended" });
    }
    catch (err) {
        next(err);
    }
});
// RBAC-protected routes (used for RBAC matrix verification & future panels)
router.get("/admin/audit-logs", authenticate, requireFullSession, requireRole(Role.SUPER_ADMIN, Role.ADMIN), async (_req, res, next) => {
    try {
        const logs = await prisma.auditLog.findMany({
            orderBy: { createdAt: "desc" },
            take: 50,
        });
        res.json({ logs });
    }
    catch (err) {
        next(err);
    }
});
router.get("/staff/leads", authenticate, requireFullSession, requireRole(Role.SUPER_ADMIN, Role.ADMIN, Role.STAFF), requirePermission("leads.read"), async (_req, res, next) => {
    try {
        const leads = await prisma.lead.findMany({
            orderBy: { createdAt: "desc" },
            take: 50,
        });
        res.json({ leads });
    }
    catch (err) {
        next(err);
    }
});
export default router;
