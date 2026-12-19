import argon2 from "argon2";
/**
 * Argon2id parameters (OWASP Password Storage Cheat Sheet compliant):
 * - memoryCost: 65536 KiB (64 MiB)
 * - timeCost: 3 iterations
 * - parallelism: 4 threads
 * - hashLength: 32 bytes
 */
export const ARGON2_OPTIONS = {
    type: argon2.argon2id,
    memoryCost: 65536,
    timeCost: 3,
    parallelism: 4,
    hashLength: 32,
    raw: false,
};
// Pre-computed dummy Argon2id hash used to equalize timing when a user is not found
let dummyHashPromise = null;
function getDummyHash() {
    if (!dummyHashPromise) {
        dummyHashPromise = argon2.hash("avaialable-dummy-timing-equalizer", ARGON2_OPTIONS);
    }
    return dummyHashPromise;
}
export async function hashPassword(password) {
    return argon2.hash(password, ARGON2_OPTIONS);
}
export async function verifyPassword(hash, password) {
    if (!hash) {
        const dummy = await getDummyHash();
        await argon2.verify(dummy, password).catch(() => false);
        return false;
    }
    try {
        return await argon2.verify(hash, password);
    }
    catch {
        return false;
    }
}
