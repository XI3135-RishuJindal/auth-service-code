package com.ecommerce.authservice.service;

import com.ecommerce.authservice.domain.exception.AuthException;
import com.ecommerce.authservice.domain.model.*;
import com.ecommerce.authservice.dto.request.ChangePasswordRequest;
import com.ecommerce.authservice.dto.request.UpdateProfileRequest;
import com.ecommerce.authservice.dto.response.UserResponse;
import com.ecommerce.authservice.event.UserEventPublisher;
import com.ecommerce.authservice.repository.AuditLogRepository;
import com.ecommerce.authservice.repository.UserRepository;
import com.ecommerce.authservice.util.PasswordUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("UserService Unit Tests")
class UserServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private AuditLogRepository auditLogRepository;
    @Mock private PasswordUtils passwordUtils;
    @Mock private UserEventPublisher eventPublisher;

    @InjectMocks
    private UserService userService;

    private User activeUser;
    private UUID userId;

    @BeforeEach
    void setUp() {
        userId = UUID.randomUUID();
        activeUser = User.builder()
                .id(userId)
                .email("alice@example.com")
                .passwordHash("$2a$12$hash")
                .firstName("Alice")
                .lastName("Smith")
                .phone("+1234567890")
                .role(UserRole.CUSTOMER)
                .status(UserStatus.ACTIVE)
                .emailVerified(true)
                .createdAt(Instant.now())
                .updatedAt(Instant.now())
                .build();
    }

    @Test
    @DisplayName("getProfile() should return user profile for existing user")
    void shouldReturnProfileForExistingUser() {
        when(userRepository.findById(userId)).thenReturn(Optional.of(activeUser));

        UserResponse response = userService.getProfile(userId);

        assertThat(response.getId()).isEqualTo(userId);
        assertThat(response.getEmail()).isEqualTo("alice@example.com");
        assertThat(response.getFirstName()).isEqualTo("Alice");
    }

    @Test
    @DisplayName("getProfile() should throw NOT_FOUND for unknown user")
    void shouldThrowNotFoundForUnknownUser() {
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> userService.getProfile(userId))
                .isInstanceOf(AuthException.class)
                .hasMessageContaining("not found");
    }

    @Test
    @DisplayName("updateProfile() should update allowed fields and publish event")
    void shouldUpdateProfileFields() {
        UpdateProfileRequest req = new UpdateProfileRequest();
        req.setFirstName("Alicia");
        req.setPhone("+9876543210");

        when(userRepository.findById(userId)).thenReturn(Optional.of(activeUser));
        when(userRepository.save(any(User.class))).thenReturn(activeUser);

        UserResponse response = userService.updateProfile(userId, req);

        verify(eventPublisher).publishUserUpdated(eq(userId), argThat(fields ->
                fields.contains("firstName") && fields.contains("phone")));
    }

    @Test
    @DisplayName("updateProfile() should throw CONFLICT on duplicate email")
    void shouldThrowConflictOnDuplicateEmail() {
        UpdateProfileRequest req = new UpdateProfileRequest();
        req.setEmail("taken@example.com");

        when(userRepository.findById(userId)).thenReturn(Optional.of(activeUser));
        when(userRepository.existsByEmail("taken@example.com")).thenReturn(true);

        assertThatThrownBy(() -> userService.updateProfile(userId, req))
                .isInstanceOf(AuthException.class)
                .hasMessageContaining("already registered");
    }

    @Test
    @DisplayName("changePassword() should update hash when current password is correct")
    void shouldChangePasswordWhenCurrentIsCorrect() {
        ChangePasswordRequest req = new ChangePasswordRequest();
        req.setCurrentPassword("OldP@ss1!");
        req.setNewPassword("NewP@ss1!");

        when(userRepository.findById(userId)).thenReturn(Optional.of(activeUser));
        when(passwordUtils.verifyPassword("OldP@ss1!", "$2a$12$hash")).thenReturn(true);
        when(passwordUtils.hashPassword("NewP@ss1!")).thenReturn("$2a$12$newhash");
        when(userRepository.save(any())).thenReturn(activeUser);

        assertThatCode(() -> userService.changePassword(userId, req)).doesNotThrowAnyException();
        verify(eventPublisher).publishPasswordChanged(userId);
    }

    @Test
    @DisplayName("changePassword() should throw UNAUTHORIZED on wrong current password")
    void shouldThrowUnauthorizedOnWrongCurrentPassword() {
        ChangePasswordRequest req = new ChangePasswordRequest();
        req.setCurrentPassword("WrongOldPass!");
        req.setNewPassword("NewP@ss1!");

        when(userRepository.findById(userId)).thenReturn(Optional.of(activeUser));
        when(passwordUtils.verifyPassword("WrongOldPass!", "$2a$12$hash")).thenReturn(false);

        assertThatThrownBy(() -> userService.changePassword(userId, req))
                .isInstanceOf(AuthException.class)
                .hasMessageContaining("Invalid");
    }

    @Test
    @DisplayName("exportData() should return all PII fields")
    void shouldExportAllPiiFields() {
        when(userRepository.findById(userId)).thenReturn(Optional.of(activeUser));

        Map<String, Object> data = userService.exportData(userId);

        assertThat(data).containsKeys("id", "email", "firstName", "lastName", "phone",
                "role", "status", "emailVerified", "createdAt", "updatedAt");
        assertThat(data.get("email")).isEqualTo("alice@example.com");
    }

    @Test
    @DisplayName("requestDeletion() should soft-delete user and publish event")
    void shouldSoftDeleteAndPublishEvent() {
        when(userRepository.findById(userId)).thenReturn(Optional.of(activeUser));
        when(userRepository.save(any())).thenReturn(activeUser);

        assertThatCode(() -> userService.requestDeletion(userId)).doesNotThrowAnyException();

        verify(userRepository).save(argThat(u -> u.getStatus() == UserStatus.DELETED));
        verify(eventPublisher).publishUserDeleted(eq(userId), any(Instant.class));
    }
}
