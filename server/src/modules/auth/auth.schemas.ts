import { z } from "zod";

export const signupSchema = z.object({
  name: z.string().trim().min(2, "Name must be at least 2 characters").max(100),
  email: z.string().trim().email("Invalid email address").toLowerCase(),
  password: z.string().min(12, "Password must be at least 12 characters").max(128),
  companyName: z.string().trim().max(120).optional(),
  turnstileToken: z.string().optional(),
});

export const verifyEmailSchema = z.object({
  token: z.string().min(16, "Invalid verification token"),
});

export const resendVerificationSchema = z.object({
  email: z.string().trim().email("Invalid email address").toLowerCase(),
});

export const loginSchema = z.object({
  email: z.string().trim().email("Invalid email address").toLowerCase(),
  password: z.string().min(1, "Password is required").max(128),
  turnstileToken: z.string().optional(),
});

export const login2faSchema = z.object({
  code: z.string().trim().min(6, "Code is required").max(16),
  isBackupCode: z.boolean().optional().default(false),
});

export const forgotPasswordSchema = z.object({
  email: z.string().trim().email("Invalid email address").toLowerCase(),
  turnstileToken: z.string().optional(),
});

export const resetPasswordSchema = z.object({
  token: z.string().min(16, "Invalid reset token"),
  newPassword: z.string().min(12, "Password must be at least 12 characters").max(128),
});

export const changePasswordSchema = z.object({
  currentPassword: z.string().min(1, "Current password is required").max(128),
  newPassword: z.string().min(12, "Password must be at least 12 characters").max(128),
});

export const totpCodeSchema = z.object({
  code: z.string().trim().min(6, "6-digit code required").max(8),
});

export const totpDisableSchema = z.object({
  password: z.string().min(1, "Password is required").max(128),
  code: z.string().trim().min(6, "6-digit code required").max(8),
});

export const impersonateSchema = z.object({
  targetUserId: z.string().min(1, "Target user ID is required"),
  reason: z.string().trim().min(3).max(200).optional(),
});

export type SignupInput = z.infer<typeof signupSchema>;
export type LoginInput = z.infer<typeof loginSchema>;
export type Login2faInput = z.infer<typeof login2faSchema>;
export type ForgotPasswordInput = z.infer<typeof forgotPasswordSchema>;
export type ResetPasswordInput = z.infer<typeof resetPasswordSchema>;
export type ChangePasswordInput = z.infer<typeof changePasswordSchema>;
