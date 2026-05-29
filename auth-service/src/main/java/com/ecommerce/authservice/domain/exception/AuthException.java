package com.ecommerce.authservice.domain.exception;

import org.springframework.http.HttpStatus;

public class AuthException extends RuntimeException {

    private final String errorCode;
    private final HttpStatus httpStatus;

    public AuthException(String errorCode, String message, HttpStatus httpStatus) {
        super(message);
        this.errorCode = errorCode;
        this.httpStatus = httpStatus;
    }

    public String getErrorCode() { return errorCode; }
    public HttpStatus getHttpStatus() { return httpStatus; }

    // Factory methods
    public static AuthException invalidCredentials() {
        return new AuthException("INVALID_CREDENTIALS", "Invalid email or password", HttpStatus.UNAUTHORIZED);
    }

    public static AuthException accountLocked() {
        return new AuthException("ACCOUNT_LOCKED", "Account is locked due to too many failed login attempts", HttpStatus.UNAUTHORIZED);
    }

    public static AuthException accountNotActive() {
        return new AuthException("ACCOUNT_NOT_ACTIVE", "Account is not active", HttpStatus.UNAUTHORIZED);
    }

    public static AuthException tokenExpired() {
        return new AuthException("TOKEN_EXPIRED", "Token has expired", HttpStatus.GONE);
    }

    public static AuthException tokenInvalid() {
        return new AuthException("TOKEN_INVALID", "Token is invalid or revoked", HttpStatus.UNAUTHORIZED);
    }

    public static AuthException emailAlreadyExists() {
        return new AuthException("EMAIL_EXISTS", "Email address is already registered", HttpStatus.CONFLICT);
    }

    public static AuthException userNotFound() {
        return new AuthException("USER_NOT_FOUND", "User not found", HttpStatus.NOT_FOUND);
    }

    public static AuthException forbidden() {
        return new AuthException("FORBIDDEN", "Access denied", HttpStatus.FORBIDDEN);
    }

    public static AuthException weakPassword() {
        return new AuthException("WEAK_PASSWORD", "Password does not meet complexity requirements", HttpStatus.BAD_REQUEST);
    }
}
