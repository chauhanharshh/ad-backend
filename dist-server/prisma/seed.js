import crypto from "node:crypto";
import { BillingInterval, PrismaClient, Role, UserStatus, } from "@prisma/client";
import argon2 from "argon2";
const prisma = new PrismaClient();
function resolveSeedPassword(envVarName) {
    const fromEnv = process.env[envVarName];
    if (fromEnv && fromEnv.trim().length >= 12) {
        return { password: fromEnv.trim(), generated: false };
    }
    const random = `${crypto.randomBytes(12).toString("base64url")}!A1a`;
    return { password: random, generated: true };
}
async function hashSeedPassword(password) {
    return argon2.hash(password, {
        type: argon2.argon2id,
        memoryCost: 65536,
        timeCost: 3,
        parallelism: 4,
        hashLength: 32,
    });
}
async function main() {
    const forceProd = process.argv.includes("--force-prod");
    if (process.env.NODE_ENV === "production" && !forceProd) {
        console.error("Refusing to run seed in NODE_ENV=production without --force-prod flag.");
        process.exit(1);
    }
    const credentialsToPrint = [];
    const usersSpec = [
        {
            role: Role.SUPER_ADMIN,
            name: "Avaialable Super Admin",
            email: process.env.SEED_SUPER_ADMIN_EMAIL || "superadmin@avaialable.com",
            pwEnv: "SEED_SUPER_ADMIN_PASSWORD",
            permissions: [],
        },
        {
            role: Role.ADMIN,
            name: "Avaialable Admin",
            email: process.env.SEED_ADMIN_EMAIL || "admin@avaialable.com",
            pwEnv: "SEED_ADMIN_PASSWORD",
            permissions: [],
        },
        {
            role: Role.STAFF,
            name: "Avaialable Staff",
            email: process.env.SEED_STAFF_EMAIL || "staff@avaialable.com",
            pwEnv: "SEED_STAFF_PASSWORD",
            permissions: [
                "leads.read",
                "leads.write",
                "customers.read",
                "tickets.read",
                "tickets.reply",
            ],
        },
        {
            role: Role.CUSTOMER,
            name: "Aarav Hospitality",
            email: process.env.SEED_CUSTOMER_EMAIL || "customer1@example.com",
            pwEnv: "SEED_CUSTOMER_PASSWORD",
            permissions: [],
        },
        {
            role: Role.CUSTOMER,
            name: "Spice Route Kitchen",
            email: "customer2@example.com",
            pwEnv: "SEED_CUSTOMER2_PASSWORD",
            permissions: [],
        },
    ];
    for (const spec of usersSpec) {
        const existing = await prisma.user.findUnique({
            where: { email: spec.email },
        });
        if (existing)
            continue;
        const { password, generated } = resolveSeedPassword(spec.pwEnv);
        const passwordHash = await hashSeedPassword(password);
        const created = await prisma.user.create({
            data: {
                email: spec.email,
                name: spec.name,
                passwordHash,
                role: spec.role,
                status: UserStatus.ACTIVE,
                emailVerifiedAt: new Date(),
            },
        });
        if (spec.role === Role.STAFF && spec.permissions.length > 0) {
            await prisma.staffPermission.create({
                data: {
                    userId: created.id,
                    permissions: spec.permissions,
                },
            });
        }
        if (generated) {
            credentialsToPrint.push({
                role: spec.role,
                email: spec.email,
                password,
            });
        }
    }
    // Seed Products & Plans (Data/Config-driven catalog)
    const daawat = await prisma.product.upsert({
        where: { slug: "daawat-cloud" },
        update: {},
        create: {
            slug: "daawat-cloud",
            name: "Daawat Cloud",
            tagline: "Cloud Restaurant Management & POS",
            description: "All-in-one POS, KOT, inventory, table reservations, and analytics for modern restaurants and cloud kitchens.",
            appUrl: "https://daawat.avaialable.com",
            sortOrder: 1,
            metadata: { category: "Restaurant POS" },
        },
    });
    await prisma.plan.upsert({
        where: { productId_slug: { productId: daawat.id, slug: "starter-monthly" } },
        update: {},
        create: {
            productId: daawat.id,
            slug: "starter-monthly",
            name: "Starter",
            description: "For single-outlet cafes and cloud kitchens",
            priceInr: 199900, // ₹1,999
            priceUsd: 2900, // $29
            interval: BillingInterval.MONTHLY,
            trialDays: 14,
            features: {
                items: ["1 Outlet", "Unlimited KOT & Billing", "Basic Inventory"],
                limits: { maxOutlets: 1, maxStaff: 5 },
            },
            sortOrder: 1,
        },
    });
    await prisma.plan.upsert({
        where: { productId_slug: { productId: daawat.id, slug: "growth-yearly" } },
        update: {},
        create: {
            productId: daawat.id,
            slug: "growth-yearly",
            name: "Growth (Annual)",
            description: "Multi-outlet POS with aggregator integrations",
            priceInr: 3999900, // ₹39,999/yr
            priceUsd: 49900, // $499/yr
            interval: BillingInterval.YEARLY,
            trialDays: 14,
            features: {
                items: ["Up to 5 Outlets", "Recipe Costing", "Priority Support"],
                limits: { maxOutlets: 5, maxStaff: 25 },
            },
            sortOrder: 2,
        },
    });
    const hotelPms = await prisma.product.upsert({
        where: { slug: "hotel-pms" },
        update: {},
        create: {
            slug: "hotel-pms",
            name: "Hotel PMS",
            tagline: "Property Management System for Hotels & Resorts",
            description: "Front desk, channel manager, housekeeping, GST billing, and guest portal built for independent hotels and chains.",
            appUrl: "https://pms.avaialable.com",
            sortOrder: 2,
            metadata: { category: "Hospitality PMS" },
        },
    });
    await prisma.plan.upsert({
        where: { productId_slug: { productId: hotelPms.id, slug: "boutique-monthly" } },
        update: {},
        create: {
            productId: hotelPms.id,
            slug: "boutique-monthly",
            name: "Boutique",
            description: "Up to 30 rooms with GST invoicing",
            priceInr: 349900, // ₹3,499
            priceUsd: 4900, // $49
            interval: BillingInterval.MONTHLY,
            trialDays: 14,
            features: {
                items: ["Up to 30 Rooms", "Front Desk & Housekeeping", "GST Folios"],
                limits: { maxRooms: 30, maxUsers: 10 },
            },
            sortOrder: 1,
        },
    });
    await prisma.taxSettings.upsert({
        where: { id: "default" },
        update: {},
        create: {
            id: "default",
            companyName: "Avaialable.com",
            stateCode: "07",
            cgstRateBps: 900,
            sgstRateBps: 900,
            igstRateBps: 1800,
            invoicePrefix: "AVA",
        },
    });
    console.log("Seed completed successfully.");
    if (credentialsToPrint.length > 0) {
        console.log("\n=== GENERATED DEMO CREDENTIALS (PRINTED ONCE) ===");
        for (const c of credentialsToPrint) {
            console.log(`[${c.role}] ${c.email}  password: ${c.password}`);
        }
        console.log("=================================================\n");
    }
}
main()
    .catch((err) => {
    console.error("Seed failed:", err);
    process.exit(1);
})
    .finally(async () => {
    await prisma.$disconnect();
});
