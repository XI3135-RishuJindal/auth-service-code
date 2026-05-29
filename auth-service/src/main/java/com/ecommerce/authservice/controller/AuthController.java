package com.ecommerce.authservice.controller;

import com.ecommerce.authservice.dto.request.*;
import com.ecommerce.authservice.dto.response.AuthResponse;
import com.ecommerce.authservice.dto.response.UserResponse;
import com.ecommerce.authservice.security.RateLimitService;
import com.ecommerce.authservice.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Auth Controller — handles all authentication-related endpoints.
 *
 * POST /api/v1/auth/register          — AC-01
 * POST /api/v1/auth/login             — AC-02
 * POST /api/v1/auth/refresh           — AC-03
 * POST /api/v1/auth/logout            — AC-04
 * POST /api/v1/auth/forgot-password   — AC-07
 * POST /api/v1/auth/reset-password    — AC-08
 * POST /api/v1/auth/verify-email
 */
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final RateLimitService rateLimitService;

    /**
     * POST /api/v1/auth/register
     * Register a new user account.
     * Returns 201 with user summary on success.
     */
    @PostMapping("/register")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterRequest request) {
        UserResponse response = authService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    /**
     * POST /api/v1/auth/login
     * Authenticate user and issue JWT access + refresh tokens.
     * Rate-limited: 5 attempts per 15 min per IP.
     */
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request,
                                              HttpServletRequest httpRequest) {
        String ipAddress = getClientIp(httpRequest);
        rateLimitService.checkLoginRateLimit(ipAddress);
        AuthResponse response = authService.login(request, ipAddress);
        return ResponseEntity.ok(response);
    }

    /**
     * POST /api/v1/auth/refresh
     * Exchange a valid refresh token for a new access token (token rotation).
     */
    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refresh(@Valid @RequestBody RefreshTokenRequest request) {
        AuthResponse response = authService.refreshTokens(request.getRefreshToken());
        return ResponseEntity.ok(response);
    }

    /**
     * POST /api/v1/auth/logout
     * Revoke the current refresh token. Requires Bearer access token.
     */
    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@Valid @RequestBody RefreshTokenRequest request) {
        authService.logout(request.getRefreshToken());
        return ResponseEntity.noContent().build();
    }

    /**
     * POST /api/v1/auth/forgot-password
     * Initiate password reset. Always returns 202 (prevents email enumeration).
     */
    @PostMapping("/forgot-password")
    public ResponseEntity<Map<String, String>> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request,
            HttpServletRequest httpRequest) {
        rateLimitService.checkLoginRateLimit(getClientIp(httpRequest));
        authService.requestPasswordReset(request.getEmail());
        return ResponseEntity.accepted()
                .body(Map.of("message", "If the email is registered, a reset link has been sent."));
    }

    /**
     * POST /api/v1/auth/reset-password
     * Complete password reset with a valid reset token.
     */
    @PostMapping("/reset-password")
    public ResponseEntity<Map<String, String>> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request) {
        authService.resetPassword(request);
        return ResponseEntity.ok(Map.of("message", "Password has been reset successfully."));
    }

    /**
     * POST /api/v1/auth/verify-email
     * Verify email address with a verification token.
     */
    @PostMapping("/verify-email")
    public ResponseEntity<Map<String, String>> verifyEmail(
            @RequestParam("token") String token) {
        authService.verifyEmail(token);
        return ResponseEntity.ok(Map.of("message", "Email verified successfully."));
    }

    private String getClientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isEmpty()) {
            return xff.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
