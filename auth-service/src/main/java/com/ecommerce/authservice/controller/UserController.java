package com.ecommerce.authservice.controller;

import com.ecommerce.authservice.domain.exception.AuthException;
import com.ecommerce.authservice.dto.request.ChangePasswordRequest;
import com.ecommerce.authservice.dto.request.UpdateProfileRequest;
import com.ecommerce.authservice.dto.response.UserResponse;
import com.ecommerce.authservice.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.UUID;

/**
 * User Profile Controller — authenticated user self-service endpoints.
 *
 * GET    /api/v1/users/me              — AC-05 (own profile)
 * PATCH  /api/v1/users/me             — AC-06 (update profile)
 * POST   /api/v1/users/me/change-password
 * GET    /api/v1/users/me/export      — GDPR data export (FR-12)
 * DELETE /api/v1/users/me             — GDPR deletion (FR-13)
 * GET    /api/v1/users/{id}           — service-to-service profile fetch (FR-11)
 */
@RestController
@RequestMapping("/api/v1/users")
@RequiredArgsConstructor
public class UserController {

    private final UserService userService;

    /**
     * GET /api/v1/users/me
     * Return the authenticated user's own profile.
     */
    @GetMapping("/me")
    public ResponseEntity<UserResponse> getMyProfile(Authentication authentication) {
        UUID userId = extractUserId(authentication);
        return ResponseEntity.ok(userService.getProfile(userId));
    }

    /**
     * PATCH /api/v1/users/me
     * Partial update of the authenticated user's profile.
     */
    @PatchMapping("/me")
    public ResponseEntity<UserResponse> updateMyProfile(@Valid @RequestBody UpdateProfileRequest request,
                                                        Authentication authentication) {
        UUID userId = extractUserId(authentication);
        return ResponseEntity.ok(userService.updateProfile(userId, request));
    }

    /**
     * POST /api/v1/users/me/change-password
     * Change password (requires current password).
     */
    @PostMapping("/me/change-password")
    public ResponseEntity<Map<String, String>> changePassword(
            @Valid @RequestBody ChangePasswordRequest request,
            Authentication authentication) {
        UUID userId = extractUserId(authentication);
        userService.changePassword(userId, request);
        return ResponseEntity.ok(Map.of("message", "Password changed successfully."));
    }

    /**
     * GET /api/v1/users/me/export
     * GDPR: Export all personal data as JSON.
     */
    @GetMapping("/me/export")
    public ResponseEntity<Map<String, Object>> exportData(Authentication authentication) {
        UUID userId = extractUserId(authentication);
        return ResponseEntity.ok(userService.exportData(userId));
    }

    /**
     * DELETE /api/v1/users/me
     * GDPR: Request account deletion (soft-delete, 30-day purge window).
     */
    @DeleteMapping("/me")
    public ResponseEntity<Map<String, String>> deleteAccount(Authentication authentication) {
        UUID userId = extractUserId(authentication);
        userService.requestDeletion(userId);
        return ResponseEntity.ok(Map.of("message", "Account deletion requested. Data will be purged within 30 days."));
    }

    /**
     * GET /api/v1/users/{id}
     * Service-to-service: fetch a user profile by ID.
     * Requires a valid service JWT.
     */
    @GetMapping("/{id}")
    public ResponseEntity<UserResponse> getUserById(@PathVariable UUID id) {
        return ResponseEntity.ok(userService.getProfile(id));
    }

    private UUID extractUserId(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            throw AuthException.forbidden();
        }
        return UUID.fromString((String) authentication.getPrincipal());
    }
}
