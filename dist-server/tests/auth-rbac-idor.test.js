import crypto from "node:crypto";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import request from "supertest";
import { generateSecret, generateSync } from "otplib";
import { Role, UserStatus } from "@prisma/client";
const { store, mockPrisma, clearStore } = vi.hoisted(() => {
    process.env.NODE_ENV = "test";
    process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
    process.env.JWT_ACCESS_SECRET = "test-secret-key-at-least-32-chars-long!!";
    process.env.PII_CURRENT_KEY_VERSION = "v1";
    process.env.PII_ENCRYPTION_KEY_v1 = "0".repeat(64);
    process.env.ENABLE_HIBP_CHECK = "false";
    process.env.LOGIN_MAX_ATTEMPTS = "3";
    process.env.LOGIN_LOCKOUT_MINUTES = "15";
    const store = {
        users: new Map(),
        staffPermissions: new Map(),
        sessions: new Map(),
        verificationTokens: new Map(),
        totpBackupCodes: new Map(),
        trustedDevices: new Map(),
        tickets: new Map(),
        leads: new Map(),
        auditLogs: [],
    };
    function clearStore() {
        store.users.clear();
        store.staffPermissions.clear();
        store.sessions.clear();
        store.verificationTokens.clear();
        store.totpBackupCodes.clear();
        store.trustedDevices.clear();
        store.tickets.clear();
        store.leads.clear();
        store.auditLogs.length = 0;
    }
    const mockPrisma = {
        $transaction: async (arg) => {
            if (Array.isArray(arg)) {
                return Promise.all(arg);
            }
            return arg(mockPrisma);
        },
        user: {
            findUnique: async ({ where, select }) => {
                let found = null;
                if (where.id)
                    found = store.users.get(where.id) ?? null;
                else if (where.email) {
                    for (const u of store.users.values()) {
                        if (u.email === where.email) {
                            found = u;
                            break;
                        }
                    }
                }
                if (!found)
                    return null;
                const copy = { ...found };
                if (select?.staffPermission) {
                    copy.staffPermission = store.staffPermissions.get(found.id) ?? null;
                }
                return copy;
            },
            create: async ({ data }) => {
                const id = data.id || crypto.randomUUID();
                const user = {
                    id,
                    email: data.email,
                    emailVerifiedAt: data.emailVerifiedAt ?? null,
                    passwordHash: data.passwordHash ?? null,
                    googleId: data.googleId ?? null,
                    name: data.name,
                    phoneEncrypted: data.phoneEncrypted ?? null,
                    companyName: data.companyName ?? null,
                    gstinEncrypted: data.gstinEncrypted ?? null,
                    billingAddressEncrypted: data.billingAddressEncrypted ?? null,
                    role: data.role ?? Role.CUSTOMER,
                    status: data.status ?? UserStatus.ACTIVE,
                    totpEnabled: data.totpEnabled ?? false,
                    totpSecretEncrypted: data.totpSecretEncrypted ?? null,
                    failedLoginAttempts: 0,
                    lastFailedLoginAt: null,
                    lockedUntil: null,
                    lastLoginAt: null,
                    createdAt: new Date(),
                    updatedAt: new Date(),
                };
                store.users.set(id, user);
                return { ...user };
            },
            update: async ({ where, data }) => {
                const u = store.users.get(where.id);
                if (!u)
                    throw new Error("User not found");
                Object.assign(u, data, { updatedAt: new Date() });
                return { ...u };
            },
        },
        session: {
            findUnique: async ({ where, include }) => {
                let found = null;
                if (where.id)
                    found = store.sessions.get(where.id) ?? null;
                else if (where.refreshTokenHash) {
                    for (const s of store.sessions.values()) {
                        if (s.refreshTokenHash === where.refreshTokenHash) {
                            found = s;
                            break;
                        }
                    }
                }
                if (!found)
                    return null;
                const copy = { ...found };
                if (include?.user) {
                    copy.user = store.users.get(found.userId) ?? null;
                }
                return copy;
            },
            findMany: async ({ where }) => {
                return Array.from(store.sessions.values()).filter((s) => s.userId === where.userId &&
                    (where.revokedAt === null ? s.revokedAt === null : true));
            },
            create: async ({ data }) => {
                const id = crypto.randomUUID();
                const s = {
                    id,
                    ...data,
                    isReused: false,
                    reusedAt: null,
                    revokedAt: null,
                    lastUsedAt: new Date(),
                    createdAt: new Date(),
                };
                store.sessions.set(id, s);
                return { ...s };
            },
            update: async ({ where, data }) => {
                const s = store.sessions.get(where.id);
                if (!s)
                    throw new Error("Session not found");
                Object.assign(s, data);
                return { ...s };
            },
            updateMany: async ({ where, data }) => {
                let count = 0;
                for (const s of store.sessions.values()) {
                    const matchId = where.id ? s.id === where.id : true;
                    const matchUser = where.userId ? s.userId === where.userId : true;
                    const matchFamily = where.familyId ? s.familyId === where.familyId : true;
                    const matchRevoked = where.revokedAt === null ? s.revokedAt === null : true;
                    if (matchId && matchUser && matchFamily && matchRevoked) {
                        Object.assign(s, data);
                        count++;
                    }
                }
                return { count };
            },
        },
        verificationToken: {
            findUnique: async ({ where }) => {
                for (const t of store.verificationTokens.values()) {
                    if (t.tokenHash === where.tokenHash) {
                        return { ...t, user: store.users.get(t.userId) };
                    }
                }
                return null;
            },
            create: async ({ data }) => {
                const id = crypto.randomUUID();
                const t = { id, ...data, usedAt: null, createdAt: new Date() };
                store.verificationTokens.set(id, t);
                return t;
            },
            update: async ({ where, data }) => {
                const t = store.verificationTokens.get(where.id);
                Object.assign(t, data);
                return t;
            },
            updateMany: async ({ where, data }) => {
                let count = 0;
                for (const t of store.verificationTokens.values()) {
                    if (t.userId === where.userId && t.type === where.type && t.usedAt === null) {
                        Object.assign(t, data);
                        count++;
                    }
                }
                return { count };
            },
        },
        totpBackupCode: {
            deleteMany: async ({ where }) => {
                for (const [k, v] of store.totpBackupCodes.entries()) {
                    if (v.userId === where.userId)
                        store.totpBackupCodes.delete(k);
                }
                return { count: 1 };
            },
            createMany: async ({ data }) => {
                for (const item of data) {
                    const id = crypto.randomUUID();
                    store.totpBackupCodes.set(id, { id, ...item, usedAt: null });
                }
                return { count: data.length };
            },
            updateMany: async ({ where, data }) => {
                for (const v of store.totpBackupCodes.values()) {
                    if (v.userId === where.userId &&
                        v.codeHash === where.codeHash &&
                        v.usedAt === null) {
                        v.usedAt = data.usedAt;
                        return { count: 1 };
                    }
                }
                return { count: 0 };
            },
        },
        trustedDevice: {
            findUnique: async ({ where }) => {
                const { userId, deviceHash } = where.userId_deviceHash;
                for (const d of store.trustedDevices.values()) {
                    if (d.userId === userId && d.deviceHash === deviceHash)
                        return d;
                }
                return null;
            },
            create: async ({ data }) => {
                const id = crypto.randomUUID();
                const d = { id, ...data, firstSeenAt: new Date(), lastSeenAt: new Date() };
                store.trustedDevices.set(id, d);
                return d;
            },
            update: async ({ where, data }) => {
                const d = store.trustedDevices.get(where.id);
                Object.assign(d, data);
                return d;
            },
        },
        supportTicket: {
            findMany: async ({ where }) => {
                return Array.from(store.tickets.values()).filter((t) => where?.userId ? t.userId === where.userId : true);
            },
            findUnique: async ({ where }) => {
                return store.tickets.get(where.id) ?? null;
            },
        },
        lead: {
            findMany: async () => Array.from(store.leads.values()),
        },
        auditLog: {
            create: async ({ data }) => {
                const entry = { id: crypto.randomUUID(), ...data, createdAt: new Date() };
                store.auditLogs.push(entry);
                return entry;
            },
            findMany: async () => [...store.auditLogs],
        },
    };
    return { store, mockPrisma, clearStore };
});
vi.mock("../server/src/lib/prisma.js", async () => {
    const actual = await vi.importActual("../server/src/lib/prisma.js");
    return {
        ...actual,
        prisma: mockPrisma,
    };
});
import { resetEnvCache } from "../server/src/config/env.js";
import { createApp } from "../server/src/app.js";
import { hashPassword } from "../server/src/modules/auth/password.service.js";
import { encryptPii } from "../server/src/lib/crypto.js";
function extractCookies(setCookieHeader) {
    const arr = Array.isArray(setCookieHeader)
        ? setCookieHeader
        : setCookieHeader
            ? [setCookieHeader]
            : [];
    const out = {};
    for (const raw of arr) {
        const [pair] = raw.split(";");
        if (!pair)
            continue;
        const eq = pair.indexOf("=");
        if (eq > 0) {
            out[pair.slice(0, eq)] = decodeURIComponent(pair.slice(eq + 1));
        }
    }
    return out;
}
describe("Auth, RBAC, 2FA, Refresh Rotation, IDOR & Impersonation", () => {
    let app;
    beforeAll(() => {
        process.env.NODE_ENV = "test";
        process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
        process.env.JWT_ACCESS_SECRET = "test-secret-key-at-least-32-chars-long!!";
        process.env.PII_CURRENT_KEY_VERSION = "v1";
        process.env.PII_ENCRYPTION_KEY_v1 = "0".repeat(64);
        process.env.ENABLE_HIBP_CHECK = "false";
        process.env.LOGIN_MAX_ATTEMPTS = "3";
        process.env.LOGIN_LOCKOUT_MINUTES = "15";
        resetEnvCache();
        app = createApp();
    });
    beforeEach(() => {
        clearStore();
    });
    it("prevents role mass assignment on signup and avoids user enumeration", async () => {
        const res1 = await request(app).post("/api/v1/auth/signup").send({
            name: "Alice",
            email: "alice@example.com",
            password: "ValidStrongPass123!",
            role: "SUPER_ADMIN", // attempted mass assignment
        });
        expect(res1.status).toBe(201);
        // Duplicate signup returns same generic 201 message (no enumeration)
        const res2 = await request(app).post("/api/v1/auth/signup").send({
            name: "Alice",
            email: "alice@example.com",
            password: "ValidStrongPass123!",
        });
        expect(res2.status).toBe(201);
        expect(res2.body.message).toBe(res1.body.message);
        const created = await mockPrisma.user.findUnique({
            where: { email: "alice@example.com" },
        });
        expect(created.role).toBe(Role.CUSTOMER);
    });
    it("locks account after max failed attempts", async () => {
        const pwHash = await hashPassword("ValidStrongPass123!");
        await mockPrisma.user.create({
            data: {
                name: "Bob",
                email: "bob@example.com",
                passwordHash: pwHash,
                role: Role.CUSTOMER,
                emailVerifiedAt: new Date(),
            },
        });
        for (let i = 0; i < 3; i++) {
            const r = await request(app).post("/api/v1/auth/login").send({
                email: "bob@example.com",
                password: "WrongPassword123!",
            });
            expect(r.status).toBe(401);
        }
        const lockedRes = await request(app).post("/api/v1/auth/login").send({
            email: "bob@example.com",
            password: "ValidStrongPass123!",
        });
        expect(lockedRes.status).toBe(403);
        expect(lockedRes.body.error.code).toBe("ACCOUNT_LOCKED");
    });
    it("rotates refresh tokens and revokes entire family on reuse detection", async () => {
        const pwHash = await hashPassword("ValidStrongPass123!");
        await mockPrisma.user.create({
            data: {
                name: "Charlie",
                email: "charlie@example.com",
                passwordHash: pwHash,
                role: Role.CUSTOMER,
                emailVerifiedAt: new Date(),
            },
        });
        const loginRes = await request(app).post("/api/v1/auth/login").send({
            email: "charlie@example.com",
            password: "ValidStrongPass123!",
        });
        expect(loginRes.status).toBe(200);
        const cookies1 = extractCookies(loginRes.headers["set-cookie"]);
        const refresh1 = cookies1["ava_refresh"];
        const csrf1 = cookies1["ava_csrf"];
        // First rotation succeeds
        const rot1 = await request(app)
            .post("/api/v1/auth/refresh")
            .set("Cookie", [`ava_refresh=${refresh1}`, `ava_csrf=${csrf1}`])
            .set("X-CSRF-Token", csrf1);
        expect(rot1.status).toBe(200);
        expect(rot1.body.accessToken).toBeTruthy();
        const cookies2 = extractCookies(rot1.headers["set-cookie"]);
        const refresh2 = cookies2["ava_refresh"];
        const csrf2 = cookies2["ava_csrf"];
        // Replay old refresh1 -> triggers reuse detection & revokes family
        const replay = await request(app)
            .post("/api/v1/auth/refresh")
            .set("Cookie", [`ava_refresh=${refresh1}`, `ava_csrf=${csrf1}`])
            .set("X-CSRF-Token", csrf1);
        expect(replay.status).toBe(401);
        // Now even the newer refresh2 from the same family is revoked
        const afterRevoke = await request(app)
            .post("/api/v1/auth/refresh")
            .set("Cookie", [`ava_refresh=${refresh2}`, `ava_csrf=${csrf2}`])
            .set("X-CSRF-Token", csrf2);
        expect(afterRevoke.status).toBe(401);
    });
    it("enforces mandatory 2FA for ADMIN/STAFF before granting full session", async () => {
        const pwHash = await hashPassword("AdminStrongPass123!");
        const admin = await mockPrisma.user.create({
            data: {
                name: "Admin User",
                email: "admin@avaialable.com",
                passwordHash: pwHash,
                role: Role.ADMIN,
                emailVerifiedAt: new Date(),
                totpEnabled: false,
            },
        });
        const loginRes = await request(app).post("/api/v1/auth/login").send({
            email: "admin@avaialable.com",
            password: "AdminStrongPass123!",
        });
        expect(loginRes.status).toBe(200);
        expect(loginRes.body.requires2FAEnrollment).toBe(true);
        const pendingToken = loginRes.body.accessToken;
        // 2fa_pending token cannot access /api/v1/me
        const meBlocked = await request(app)
            .get("/api/v1/me")
            .set("Authorization", `Bearer ${pendingToken}`);
        expect(meBlocked.status).toBe(403);
        expect(meBlocked.body.error.code).toBe("TWO_FACTOR_REQUIRED");
        // Can enroll and verify 2FA to upgrade to full session
        const enrollRes = await request(app)
            .get("/api/v1/auth/2fa/enroll")
            .set("Authorization", `Bearer ${pendingToken}`);
        expect(enrollRes.status).toBe(200);
        const code = generateSync({ secret: enrollRes.body.manualSecret });
        const verifyRes = await request(app)
            .post("/api/v1/auth/2fa/verify")
            .set("Authorization", `Bearer ${pendingToken}`)
            .send({ code });
        expect(verifyRes.status).toBe(200);
        expect(verifyRes.body.accessToken).toBeTruthy();
        expect(verifyRes.body.backupCodes).toHaveLength(8);
        // Upgraded full token now accesses /api/v1/me and /api/v1/me/admin/audit-logs
        const meOk = await request(app)
            .get("/api/v1/me")
            .set("Authorization", `Bearer ${verifyRes.body.accessToken}`);
        expect(meOk.status).toBe(200);
        expect(meOk.body.id).toBe(admin.id);
    });
    it("enforces RBAC matrix across CUSTOMER, STAFF (with/without perm), ADMIN", async () => {
        const pwHash = await hashPassword("PassStrong123456!");
        const totpSecret = generateSecret();
        const encSecret = encryptPii(totpSecret);
        const customer = await mockPrisma.user.create({
            data: {
                name: "Cust",
                email: "cust@example.com",
                passwordHash: pwHash,
                role: Role.CUSTOMER,
                emailVerifiedAt: new Date(),
            },
        });
        const staffNoPerm = await mockPrisma.user.create({
            data: {
                name: "Staff1",
                email: "staff1@avaialable.com",
                passwordHash: pwHash,
                role: Role.STAFF,
                emailVerifiedAt: new Date(),
                totpEnabled: true,
                totpSecretEncrypted: encSecret,
            },
        });
        const staffWithPerm = await mockPrisma.user.create({
            data: {
                name: "Staff2",
                email: "staff2@avaialable.com",
                passwordHash: pwHash,
                role: Role.STAFF,
                emailVerifiedAt: new Date(),
                totpEnabled: true,
                totpSecretEncrypted: encSecret,
            },
        });
        store.staffPermissions.set(staffWithPerm.id, {
            userId: staffWithPerm.id,
            permissions: ["leads.read"],
        });
        const loginCustomer = await request(app)
            .post("/api/v1/auth/login")
            .send({ email: customer.email, password: "PassStrong123456!" });
        const custToken = loginCustomer.body.accessToken;
        const loginStaff1 = await request(app)
            .post("/api/v1/auth/login")
            .send({ email: staffNoPerm.email, password: "PassStrong123456!" });
        const staff1Full = await request(app)
            .post("/api/v1/auth/login/2fa")
            .set("Authorization", `Bearer ${loginStaff1.body.accessToken}`)
            .send({ code: generateSync({ secret: totpSecret }) });
        const loginStaff2 = await request(app)
            .post("/api/v1/auth/login")
            .send({ email: staffWithPerm.email, password: "PassStrong123456!" });
        const staff2Full = await request(app)
            .post("/api/v1/auth/login/2fa")
            .set("Authorization", `Bearer ${loginStaff2.body.accessToken}`)
            .send({ code: generateSync({ secret: totpSecret }) });
        // Customer cannot access staff or admin routes
        expect((await request(app)
            .get("/api/v1/me/staff/leads")
            .set("Authorization", `Bearer ${custToken}`)).status).toBe(403);
        expect((await request(app)
            .get("/api/v1/me/admin/audit-logs")
            .set("Authorization", `Bearer ${custToken}`)).status).toBe(403);
        // Staff without leads.read gets 403 on /staff/leads; Staff with leads.read gets 200
        expect((await request(app)
            .get("/api/v1/me/staff/leads")
            .set("Authorization", `Bearer ${staff1Full.body.accessToken}`)).status).toBe(403);
        expect((await request(app)
            .get("/api/v1/me/staff/leads")
            .set("Authorization", `Bearer ${staff2Full.body.accessToken}`)).status).toBe(200);
        // Staff cannot access admin audit-logs
        expect((await request(app)
            .get("/api/v1/me/admin/audit-logs")
            .set("Authorization", `Bearer ${staff2Full.body.accessToken}`)).status).toBe(403);
    });
    it("prevents IDOR: Customer A cannot read Customer B's ticket (returns 404)", async () => {
        const pwHash = await hashPassword("PassStrong123456!");
        const custA = await mockPrisma.user.create({
            data: {
                name: "CustA",
                email: "custa@example.com",
                passwordHash: pwHash,
                role: Role.CUSTOMER,
                emailVerifiedAt: new Date(),
            },
        });
        const custB = await mockPrisma.user.create({
            data: {
                name: "CustB",
                email: "custb@example.com",
                passwordHash: pwHash,
                role: Role.CUSTOMER,
                emailVerifiedAt: new Date(),
            },
        });
        store.tickets.set("t-b", { id: "t-b", userId: custB.id, subject: "Secret" });
        const loginA = await request(app)
            .post("/api/v1/auth/login")
            .send({ email: custA.email, password: "PassStrong123456!" });
        const res = await request(app)
            .get("/api/v1/me/tickets/t-b")
            .set("Authorization", `Bearer ${loginA.body.accessToken}`);
        expect(res.status).toBe(404);
    });
    it("enforces impersonation restrictions and audit logging", async () => {
        const pwHash = await hashPassword("PassStrong123456!");
        const totpSecret = generateSecret();
        const superAdmin = await mockPrisma.user.create({
            data: {
                name: "Super",
                email: "super@avaialable.com",
                passwordHash: pwHash,
                role: Role.SUPER_ADMIN,
                emailVerifiedAt: new Date(),
                totpEnabled: true,
                totpSecretEncrypted: encryptPii(totpSecret),
            },
        });
        const admin = await mockPrisma.user.create({
            data: {
                name: "Admin",
                email: "adm@avaialable.com",
                passwordHash: pwHash,
                role: Role.ADMIN,
                emailVerifiedAt: new Date(),
                totpEnabled: true,
                totpSecretEncrypted: encryptPii(totpSecret),
            },
        });
        const customer = await mockPrisma.user.create({
            data: {
                name: "Cust",
                email: "c@example.com",
                passwordHash: pwHash,
                role: Role.CUSTOMER,
                emailVerifiedAt: new Date(),
            },
        });
        const l1 = await request(app)
            .post("/api/v1/auth/login")
            .send({ email: admin.email, password: "PassStrong123456!" });
        const l2 = await request(app)
            .post("/api/v1/auth/login/2fa")
            .set("Authorization", `Bearer ${l1.body.accessToken}`)
            .send({ code: generateSync({ secret: totpSecret }) });
        const adminToken = l2.body.accessToken;
        // Cannot impersonate SUPER_ADMIN
        const denySuper = await request(app)
            .post("/api/v1/me/impersonate")
            .set("Authorization", `Bearer ${adminToken}`)
            .send({ targetUserId: superAdmin.id });
        expect(denySuper.status).toBe(403);
        // Can impersonate CUSTOMER
        const impRes = await request(app)
            .post("/api/v1/me/impersonate")
            .set("Authorization", `Bearer ${adminToken}`)
            .send({ targetUserId: customer.id, reason: "Support check" });
        expect(impRes.status).toBe(200);
        const impToken = impRes.body.accessToken;
        // /me includes impersonation banner flag
        const meRes = await request(app)
            .get("/api/v1/me")
            .set("Authorization", `Bearer ${impToken}`);
        expect(meRes.status).toBe(200);
        expect(meRes.body.impersonation).toEqual({
            active: true,
            impersonatedById: admin.id,
        });
        // Cannot change password while impersonating
        const pwRes = await request(app)
            .post("/api/v1/auth/change-password")
            .set("Authorization", `Bearer ${impToken}`)
            .send({
            currentPassword: "PassStrong123456!",
            newPassword: "NewStrongPass12345!",
        });
        expect(pwRes.status).toBe(403);
        expect(pwRes.body.error.code).toBe("IMPERSONATION_RESTRICTED");
        // Audit log recorded IMPERSONATION_STARTED
        expect(store.auditLogs.some((l) => l.action === "IMPERSONATION_STARTED")).toBe(true);
    });
});
