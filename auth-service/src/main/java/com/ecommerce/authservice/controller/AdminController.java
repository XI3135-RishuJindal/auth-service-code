package com.ecommerce.authservice.controller;

import com.ecommerce.authservice.domain.model.UserRole;
import com.ecommerce.authservice.domain.model.UserStatus;
import com.ecommerce.authservice.dto.request.UpdateUserRoleRequest;
import com.ecommerce.authservice.dto.request.UpdateUserStatusRequest;
import com.ecommerce.authservice.dto.response.PagedResponse;
import com.ecommerce.authservice.dto.response.UserResponse;
import com.ecommerce.authservice.service.AdminService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

/**
 * Admin Controller — user management operations (admin role required).
 *
 * GET   /api/v1/admin/users            — US-11 paginated user list
 * GET   /api/v1/admin/users/{id}       — get user by ID
 * PATCH /api/v1/admin/users/{id}/status — US-12 activate/deactivate
 * PATCH /api/v1/admin/users/{id}/role   — US-13 / AC-09 assign role
 */
@RestController
@RequestMapping("/api/v1/admin")
@RequiredArgsConstructor
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    private final AdminService adminService;

    /**
     * GET /api/v1/admin/users?search=&page=0&size=20
     * List all users with optional search and pagination.
     */
    @GetMapping("/users")
    public ResponseEntity<PagedResponse<UserResponse>> listUsers(
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return ResponseEntity.ok(adminService.listUsers(search, page, size));
    }

    /**
     * GET /api/v1/admin/users/{id}
     * Get a specific user by ID.
     */
    @GetMapping("/users/{id}")
    public ResponseEntity<UserResponse> getUserById(@PathVariable UUID id) {
        return ResponseEntity.ok(adminService.getUserById(id));
    }

    /**
     * PATCH /api/v1/admin/users/{id}/status
     * Activate or deactivate a user account.
     */
    @PatchMapping("/users/{id}/status")
    public ResponseEntity<UserResponse> updateStatus(@PathVariable UUID id,
                                                     @Valid @RequestBody UpdateUserStatusRequest request) {
        return ResponseEntity.ok(adminService.updateStatus(id, request.getStatus()));
    }

    /**
     * PATCH /api/v1/admin/users/{id}/role
     * Assign a role to a user.
     */
    @PatchMapping("/users/{id}/role")
    public ResponseEntity<UserResponse> updateRole(@PathVariable UUID id,
                                                   @Valid @RequestBody UpdateUserRoleRequest request) {
        return ResponseEntity.ok(adminService.updateRole(id, request.getRole()));
    }
}
