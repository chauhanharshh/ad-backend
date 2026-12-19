export class AppError extends Error {
    statusCode;
    code;
    isOperational;
    details;
    constructor(statusCode, code, message, details, isOperational = true) {
        super(message);
        this.statusCode = statusCode;
        this.code = code;
        this.details = details;
        this.isOperational = isOperational;
        Object.setPrototypeOf(this, new.target.prototype);
    }
}
export class BadRequestError extends AppError {
    constructor(message = "Invalid request", details) {
        super(400, "BAD_REQUEST", message, details);
    }
}
export class UnauthorizedError extends AppError {
    constructor(message = "Authentication required", code = "UNAUTHORIZED") {
        super(401, code, message);
    }
}
export class ForbiddenError extends AppError {
    constructor(message = "Access denied", code = "FORBIDDEN") {
        super(403, code, message);
    }
}
export class NotFoundError extends AppError {
    constructor(message = "Resource not found") {
        super(404, "NOT_FOUND", message);
    }
}
export class ConflictError extends AppError {
    constructor(message = "Conflict", code = "CONFLICT") {
        super(409, code, message);
    }
}
export class TooManyRequestsError extends AppError {
    constructor(message = "Too many requests, please try again later") {
        super(429, "RATE_LIMITED", message);
    }
}
