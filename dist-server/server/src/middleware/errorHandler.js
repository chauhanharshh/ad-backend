import { ZodError } from "zod";
import { AppError } from "../utils/errors.js";
import { logger } from "../lib/logger.js";
export function errorHandler(err, req, res, _next) {
    const requestId = req.requestId || "unknown";
    if (err instanceof ZodError) {
        res.status(400).json({
            error: {
                code: "VALIDATION_ERROR",
                message: "Invalid input data",
                requestId,
                details: err.issues.map((i) => ({
                    path: i.path.join("."),
                    message: i.message,
                })),
            },
        });
        return;
    }
    if (err instanceof AppError) {
        if (!err.isOperational) {
            logger.error({ err, requestId }, "Non-operational AppError");
        }
        res.status(err.statusCode).json({
            error: {
                code: err.code,
                message: err.message,
                requestId,
                ...(err.details ? { details: err.details } : {}),
            },
        });
        return;
    }
    // Never leak stack traces, DB errors, or internal details to clients
    logger.error({ err, requestId, path: req.path }, "Unhandled server error");
    res.status(500).json({
        error: {
            code: "INTERNAL_ERROR",
            message: "An unexpected error occurred",
            requestId,
        },
    });
}
