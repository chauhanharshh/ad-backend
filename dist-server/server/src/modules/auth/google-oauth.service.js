import crypto from "node:crypto";
import { createRemoteJWKSet, jwtVerify, SignJWT } from "jose";
import { Role, UserStatus } from "@prisma/client";
import { getEnv } from "../../config/env.js";
import { prisma } from "../../lib/prisma.js";
import { BadRequestError, ForbiddenError, UnauthorizedError, } from "../../utils/errors.js";
const GOOGLE_JWKS = createRemoteJWKSet(new URL("https://www.googleapis.com/oauth2/v3/certs"));
export const OAUTH_STATE_COOKIE = "ava_oauth_state";
function getStateSecret() {
    return new TextEncoder().encode(getEnv().JWT_ACCESS_SECRET);
}
function base64UrlSha256(input) {
    return crypto.createHash("sha256").update(input, "ascii").digest("base64url");
}
export async function createGoogleAuthUrl() {
    const env = getEnv();
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_REDIRECT_URI) {
        throw new BadRequestError("Google OAuth is not configured");
    }
    const state = crypto.randomBytes(24).toString("base64url");
    const nonce = crypto.randomBytes(24).toString("base64url");
    const codeVerifier = crypto.randomBytes(48).toString("base64url");
    const codeChallenge = base64UrlSha256(codeVerifier);
    const signedStateCookie = await new SignJWT({
        state,
        nonce,
        codeVerifier,
    })
        .setProtectedHeader({ alg: "HS256" })
        .setIssuedAt()
        .setExpirationTime("10m")
        .sign(getStateSecret());
    const params = new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        redirect_uri: env.GOOGLE_REDIRECT_URI,
        response_type: "code",
        scope: "openid email profile",
        state,
        nonce,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        access_type: "online",
        prompt: "select_account",
    });
    return {
        url: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
        signedStateCookie,
    };
}
export async function handleGoogleCallback(opts) {
    const env = getEnv();
    if (!env.GOOGLE_CLIENT_ID ||
        !env.GOOGLE_CLIENT_SECRET ||
        !env.GOOGLE_REDIRECT_URI) {
        throw new BadRequestError("Google OAuth is not configured");
    }
    if (!opts.signedStateCookie) {
        throw new UnauthorizedError("Missing OAuth state cookie");
    }
    let saved;
    try {
        const { payload } = await jwtVerify(opts.signedStateCookie, getStateSecret());
        saved = {
            state: String(payload.state),
            nonce: String(payload.nonce),
            codeVerifier: String(payload.codeVerifier),
        };
    }
    catch {
        throw new UnauthorizedError("Invalid or expired OAuth state");
    }
    if (saved.state !== opts.state) {
        throw new UnauthorizedError("OAuth state mismatch");
    }
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
            code: opts.code,
            client_id: env.GOOGLE_CLIENT_ID,
            client_secret: env.GOOGLE_CLIENT_SECRET,
            redirect_uri: env.GOOGLE_REDIRECT_URI,
            grant_type: "authorization_code",
            code_verifier: saved.codeVerifier,
        }),
    });
    if (!tokenRes.ok) {
        throw new UnauthorizedError("Failed to exchange Google authorization code");
    }
    const tokenJson = (await tokenRes.json());
    if (!tokenJson.id_token) {
        throw new UnauthorizedError("Missing Google ID token");
    }
    const { payload: idClaims } = await jwtVerify(tokenJson.id_token, GOOGLE_JWKS, {
        issuer: ["https://accounts.google.com", "accounts.google.com"],
        audience: env.GOOGLE_CLIENT_ID,
    });
    if (idClaims.nonce !== saved.nonce) {
        throw new UnauthorizedError("Google ID token nonce mismatch");
    }
    const googleSub = typeof idClaims.sub === "string" ? idClaims.sub : null;
    const email = typeof idClaims.email === "string"
        ? idClaims.email.trim().toLowerCase()
        : null;
    const emailVerified = idClaims.email_verified === true;
    const name = typeof idClaims.name === "string" && idClaims.name.trim()
        ? idClaims.name.trim()
        : "Google User";
    if (!googleSub || !email || !emailVerified) {
        throw new ForbiddenError("Google account must have a verified email address");
    }
    // 1. Existing user linked by googleId
    let user = await prisma.user.findUnique({ where: { googleId: googleSub } });
    if (!user) {
        // 2. Check existing user by email — NEVER auto-link unverified local accounts
        const byEmail = await prisma.user.findUnique({ where: { email } });
        if (byEmail) {
            if (!byEmail.emailVerifiedAt) {
                throw new ForbiddenError("An account with this email already exists and is not verified. Please verify your email before using Google Sign-In.");
            }
            user = await prisma.user.update({
                where: { id: byEmail.id },
                data: { googleId: googleSub },
            });
        }
        else {
            // 3. Create new CUSTOMER account
            user = await prisma.user.create({
                data: {
                    email,
                    name,
                    googleId: googleSub,
                    emailVerifiedAt: new Date(),
                    role: Role.CUSTOMER,
                    status: UserStatus.ACTIVE,
                },
            });
        }
    }
    if (user.status !== UserStatus.ACTIVE) {
        throw new ForbiddenError("Account is suspended or inactive");
    }
    return user;
}
