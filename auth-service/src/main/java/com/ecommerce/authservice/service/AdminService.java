package com.ecommerce.authservice.service;

import com.ecommerce.authservice.domain.exception.AuthException;
import com.ecommerce.authservice.domain.model.UserRole;
import com.ecommerce.authservice.domain.model.UserStatus;
import com.ecommerce.authservice.dto.response.PagedResponse;
import com.ecommerce.authservice.dto.response.UserResponse;
import com.ecommerce.authservice.event.UserEventPublisher;
import com.ecommerce.authservice.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
public class AdminService {

    private final UserRepository userRepository;
    private final UserEventPublisher eventPublisher;

    /**
     * List users with pagination and optional search.
     * US-11: Admin can list, search, and filter all users.
     */
    @Transactional(readOnly = true)
    public PagedResponse<UserResponse> listUsers(String search, int page, int size) {
        PageRequest pageable = PageRequest.of(page, size, Sort.by("createdAt").descending());
        Page<com.ecommerce.authservice.domain.model.User> userPage =
                userRepository.findAllActive(search, pageable);

        List<UserResponse> content = userPage.getContent().stream()
                .map(this::toUserResponse)
                .toList();

        return PagedResponse.<UserResponse>builder()
                .content(content)
                .page(page)
                .size(size)
                .totalElements(userPage.getTotalElements())
                .totalPages(userPage.getTotalPages())
                .last(userPage.isLast())
                .build();
    }

    /**
     * Get a user by ID (admin access).
     */
    @Transactional(readOnly = true)
    public UserResponse getUserById(UUID userId) {
        return userRepository.findById(userId)
                .map(this::toUserResponse)
                .orElseThrow(AuthException::userNotFound);
    }

    /**
     * Activate or deactivate a user account.
     * US-12: Admin can deactivate or reactivate a user account.
     */
    @Transactional
    public UserResponse updateStatus(UUID userId, UserStatus status) {
        userRepository.findById(userId).orElseThrow(AuthException::userNotFound);
        userRepository.updateStatus(userId, status, Instant.now());
        eventPublisher.publishUserUpdated(userId, List.of("status"));
        log.info("Admin updated user status: userId={}, status={}", userId, status);
        return getUserById(userId);
    }

    /**
     * Assign a role to a user.
     * US-13: Admin can assign or revoke roles.
     * AC-09: Admin users can assign roles to other users.
     */
    @Transactional
    public UserResponse updateRole(UUID userId, UserRole role) {
        userRepository.findById(userId).orElseThrow(AuthException::userNotFound);
        userRepository.updateRole(userId, role, Instant.now());
        eventPublisher.publishUserUpdated(userId, List.of("role"));
        log.info("Admin updated user role: userId={}, role={}", userId, role);
        return getUserById(userId);
    }

    private UserResponse toUserResponse(com.ecommerce.authservice.domain.model.User user) {
        return UserResponse.builder()
                .id(user.getId())
                .email(user.getEmail())
                .firstName(user.getFirstName())
                .lastName(user.getLastName())
                .phone(user.getPhone())
                .role(user.getRole())
                .status(user.getStatus())
                .emailVerified(user.isEmailVerified())
                .createdAt(user.getCreatedAt())
                .updatedAt(user.getUpdatedAt())
                .build();
    }
}
