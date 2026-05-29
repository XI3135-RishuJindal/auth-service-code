package com.ecommerce.authservice.service;

import com.ecommerce.authservice.domain.exception.AuthException;
import com.ecommerce.authservice.domain.model.AuditLog;
import com.ecommerce.authservice.domain.model.User;
import com.ecommerce.authservice.domain.model.UserStatus;
import com.ecommerce.authservice.dto.request.ChangePasswordRequest;
import com.ecommerce.authservice.dto.request.UpdateProfileRequest;
import com.ecommerce.authservice.dto.response.UserResponse;
import com.ecommerce.authservice.event.UserEventPublisher;
import com.ecommerce.authservice.repository.AuditLogRepository;
import com.ecommerce.authservice.repository.UserRepository;
import com.ecommerce.authservice.util.PasswordUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class UserService {

    private final UserRepository userRepository;
    private final AuditLogRepository auditLogRepository;
    private final PasswordUtils passwordUtils;
    private final UserEventPublisher eventPublisher;

    /**
     * Retrieve a user profile by ID.
     * AC-05: An authenticated user can retrieve their own profile.
     */
    @Transactional(readOnly = true)
    public UserResponse getProfile(UUID userId) {
        User user = findActiveUser(userId);
        return toUserResponse(user);
    }

    /**
     * Update a user's profile fields (partial update).
     * AC-06: An authenticated user can update their own profile.
     */
    @Transactional
    public UserResponse updateProfile(UUID userId, UpdateProfileRequest request) {
        User user = findActiveUser(userId);
        List<String> changedFields = new ArrayList<>();

        if (request.getEmail() != null && !request.getEmail().equals(user.getEmail())) {
            if (userRepository.existsByEmail(request.getEmail())) {
                throw AuthException.emailAlreadyExists();
            }
            user.setEmail(request.getEmail().toLowerCase().trim());
            changedFields.add("email");
        }
        if (request.getFirstName() != null) {
            user.setFirstName(request.getFirstName());
            changedFields.add("firstName");
        }
        if (request.getLastName() != null) {
            user.setLastName(request.getLastName());
            changedFields.add("lastName");
        }
        if (request.getPhone() != null) {
            user.setPhone(request.getPhone());
            changedFields.add("phone");
        }

        User saved = userRepository.save(user);
        if (!changedFields.isEmpty()) {
            eventPublisher.publishUserUpdated(saved.getId(), changedFields);
        }

        return toUserResponse(saved);
    }

    /**
     * Change password (authenticated — requires current password verification).
     */
    @Transactional
    public void changePassword(UUID userId, ChangePasswordRequest request) {
        User user = findActiveUser(userId);

        if (!passwordUtils.verifyPassword(request.getCurrentPassword(), user.getPasswordHash())) {
            throw AuthException.invalidCredentials();
        }

        user.setPasswordHash(passwordUtils.hashPassword(request.getNewPassword()));
        userRepository.save(user);

        eventPublisher.publishPasswordChanged(userId);
        recordAuditLog(userId, "PASSWORD_CHANGED", null, null);
    }

    /**
     * GDPR: Export all personal data for a user as a map.
     * FR-12: GET /api/v1/users/me/export
     */
    @Transactional(readOnly = true)
    public Map<String, Object> exportData(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(AuthException::userNotFound);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("id", user.getId());
        data.put("email", user.getEmail());
        data.put("firstName", user.getFirstName());
        data.put("lastName", user.getLastName());
        data.put("phone", user.getPhone());
        data.put("role", user.getRole());
        data.put("status", user.getStatus());
        data.put("emailVerified", user.isEmailVerified());
        data.put("createdAt", user.getCreatedAt());
        data.put("updatedAt", user.getUpdatedAt());
        return data;
    }

    /**
     * GDPR: Soft-delete a user and schedule hard-delete after 30 days.
     * FR-13: DELETE /api/v1/users/me
     */
    @Transactional
    public void requestDeletion(UUID userId) {
        User user = findActiveUser(userId);
        user.setStatus(UserStatus.DELETED);
        user.setDeletedAt(Instant.now());
        userRepository.save(user);

        Instant scheduledPurge = Instant.now().plus(30, ChronoUnit.DAYS);
        eventPublisher.publishUserDeleted(userId, scheduledPurge);

        log.info("User soft-deleted: userId={}, scheduledPurge={}", userId, scheduledPurge);
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private User findActiveUser(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(AuthException::userNotFound);
        if (user.getStatus() == UserStatus.DELETED) {
            throw AuthException.userNotFound();
        }
        return user;
    }

    private void recordAuditLog(UUID userId, String action, String ipAddress, Map<String, Object> metadata) {
        AuditLog audit = AuditLog.builder()
                .userId(userId)
                .action(action)
                .ipAddress(ipAddress)
                .metadata(metadata)
                .build();
        auditLogRepository.save(audit);
    }

    private UserResponse toUserResponse(User user) {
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
