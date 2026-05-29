package com.ecommerce.authservice.service;

import com.ecommerce.authservice.config.JwtProperties;
import com.ecommerce.authservice.domain.exception.AuthException;
import com.ecommerce.authservice.domain.model.*;
import com.ecommerce.authservice.dto.request.LoginRequest;
import com.ecommerce.authservice.dto.request.RegisterRequest;
import com.ecommerce.authservice.dto.request.ResetPasswordRequest;
import com.ecommerce.authservice.dto.response.AuthResponse;
import com.ecommerce.authservice.dto.response.UserResponse;
import com.ecommerce.authservice.event.UserEventPublisher;
import com.ecommerce.authservice.repository.AuditLogRepository;
import com.ecommerce.authservice.repository.ResetTokenRepository;
import com.ecommerce.authservice.repository.UserRepository;
import com.ecommerce.authservice.util.PasswordUtils;
import com.ecommerce.authservice.util.TokenUtils;
import io.micrometer.core.instrument.Counter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("AuthService Unit Tests")
class AuthServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private ResetTokenRepository resetTokenRepository;
    @Mock private AuditLogRepository auditLogRepository;
    @Mock private PasswordUtils passwordUtils;
    @Mock private TokenUtils tokenUtils;
    @Mock private TokenService tokenService;
    @Mock private UserEventPublisher eventPublisher;
    @Mock private JwtProperties jwtProperties;
    @Mock private Counter authLoginTotal;
    @Mock private Counter authLoginFailuresTotal;
    @Mock private Counter userRegistrationTotal;

    @InjectMocks
    private AuthService authService;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(authService, "maxLoginAttempts", 5);
    }

    // ── Registration ──────────────────────────────────────────────────────────

    @Nested
    @DisplayName("register()")
    class Register {

        @Test
        @DisplayName("should register a new user successfully")
        void shouldRegisterNewUser() {
            RegisterRequest req = new RegisterRequest();
            req.setEmail("alice@example.com");
            req.setPassword("P@ssw0rd!");
            req.setFirstName("Alice");
            req.setLastName("Smith");

            when(userRepository.existsByEmail("alice@example.com")).thenReturn(false);
            when(passwordUtils.hashPassword("P@ssw0rd!")).thenReturn("$2a$12$hash");

            User savedUser = User.builder()
                    .id(UUID.randomUUID())
                    .email("alice@example.com")
                    .passwordHash("$2a$12$hash")
                    .firstName("Alice")
                    .lastName("Smith")
                    .role(UserRole.CUSTOMER)
                    .status(UserStatus.ACTIVE)
                    .createdAt(Instant.now())
                    .updatedAt(Instant.now())
                    .build();
            when(userRepository.save(any(User.class))).thenReturn(savedUser);

            UserResponse response = authService.register(req);

            assertThat(response).isNotNull();
            assertThat(response.getEmail()).isEqualTo("alice@example.com");
            assertThat(response.getFirstName()).isEqualTo("Alice");
            verify(userRegistrationTotal).increment();
            verify(eventPublisher).publishUserRegistered(any(), eq("alice@example.com"), eq("CUSTOMER"));
        }

        @Test
        @DisplayName("should throw CONFLICT when email already exists")
        void shouldThrowConflictOnDuplicateEmail() {
            RegisterRequest req = new RegisterRequest();
            req.setEmail("existing@example.com");
            req.setPassword("P@ssw0rd!");
            req.setFirstName("Bob");
            req.setLastName("Jones");

            when(userRepository.existsByEmail("existing@example.com")).thenReturn(true);

            assertThatThrownBy(() -> authService.register(req))
                    .isInstanceOf(AuthException.class)
                    .hasMessageContaining("already registered");
        }
    }

    // ── Login ─────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("login()")
    class Login {

        private User activeUser;

        @BeforeEach
        void setUpUser() {
            activeUser = User.builder()
                    .id(UUID.randomUUID())
                    .email("alice@example.com")
                    .passwordHash("$2a$12$hash")
                    .firstName("Alice")
                    .lastName("Smith")
                    .role(UserRole.CUSTOMER)
                    .status(UserStatus.ACTIVE)
                    .failedLoginCount(0)
                    .createdAt(Instant.now())
                    .updatedAt(Instant.now())
                    .build();
        }

        @Test
        @DisplayName("should return tokens on valid credentials")
        void shouldReturnTokensOnValidLogin() {
            LoginRequest req = new LoginRequest();
            req.setEmail("alice@example.com");
            req.setPassword("P@ssw0rd!");

            when(userRepository.findByEmail("alice@example.com")).thenReturn(Optional.of(activeUser));
            when(passwordUtils.verifyPassword("P@ssw0rd!", "$2a$12$hash")).thenReturn(true);
            when(tokenService.generateAccessToken(activeUser)).thenReturn("access.token.jwt");
            when(tokenService.generateRefreshToken(activeUser)).thenReturn("raw-refresh-token");
            when(tokenService.getAccessTokenTtlSeconds()).thenReturn(900L);
            when(userRepository.save(any())).thenReturn(activeUser);

            AuthResponse response = authService.login(req, "127.0.0.1");

            assertThat(response.getAccessToken()).isEqualTo("access.token.jwt");
            assertThat(response.getRefreshToken()).isEqualTo("raw-refresh-token");
            assertThat(response.getTokenType()).isEqualTo("Bearer");
            verify(auditLogRepository).save(argThat(log -> "LOGIN_SUCCESS".equals(log.getAction())));
        }

        @Test
        @DisplayName("should throw UNAUTHORIZED on wrong password")
        void shouldThrowUnauthorizedOnWrongPassword() {
            LoginRequest req = new LoginRequest();
            req.setEmail("alice@example.com");
            req.setPassword("WrongPassword!");

            when(userRepository.findByEmail("alice@example.com")).thenReturn(Optional.of(activeUser));
            when(passwordUtils.verifyPassword("WrongPassword!", "$2a$12$hash")).thenReturn(false);
            when(userRepository.save(any())).thenReturn(activeUser);

            assertThatThrownBy(() -> authService.login(req, "127.0.0.1"))
                    .isInstanceOf(AuthException.class)
                    .hasMessageContaining("Invalid email or password");

            verify(authLoginFailuresTotal).increment();
        }

        @Test
        @DisplayName("should throw UNAUTHORIZED when user not found")
        void shouldThrowUnauthorizedWhenUserNotFound() {
            LoginRequest req = new LoginRequest();
            req.setEmail("unknown@example.com");
            req.setPassword("P@ssw0rd!");

            when(userRepository.findByEmail("unknown@example.com")).thenReturn(Optional.empty());

            assertThatThrownBy(() -> authService.login(req, "127.0.0.1"))
                    .isInstanceOf(AuthException.class)
                    .hasMessageContaining("Invalid email or password");
        }

        @Test
        @DisplayName("should throw UNAUTHORIZED when account is locked")
        void shouldThrowUnauthorizedWhenAccountLocked() {
            activeUser.setStatus(UserStatus.LOCKED);
            activeUser.setLockoutUntil(Instant.now().plus(10, ChronoUnit.MINUTES));

            LoginRequest req = new LoginRequest();
            req.setEmail("alice@example.com");
            req.setPassword("P@ssw0rd!");

            when(userRepository.findByEmail("alice@example.com")).thenReturn(Optional.of(activeUser));

            assertThatThrownBy(() -> authService.login(req, "127.0.0.1"))
                    .isInstanceOf(AuthException.class)
                    .hasMessageContaining("locked");
        }

        @Test
        @DisplayName("should lock account after 5 consecutive failures")
        void shouldLockAccountAfter5Failures() {
            activeUser.setFailedLoginCount(4); // One more will trigger lockout

            LoginRequest req = new LoginRequest();
            req.setEmail("alice@example.com");
            req.setPassword("WrongPassword!");

            when(userRepository.findByEmail("alice@example.com")).thenReturn(Optional.of(activeUser));
            when(passwordUtils.verifyPassword(any(), any())).thenReturn(false);
            when(userRepository.save(any())).thenReturn(activeUser);

            assertThatThrownBy(() -> authService.login(req, "127.0.0.1"))
                    .isInstanceOf(AuthException.class);

            verify(eventPublisher).publishUserLocked(any(UUID.class), any(Instant.class));
        }
    }

    // ── Password Reset ────────────────────────────────────────────────────────

    @Nested
    @DisplayName("resetPassword()")
    class ResetPassword {

        @Test
        @DisplayName("should complete password reset with valid token")
        void shouldResetPasswordWithValidToken() {
            User user = User.builder().id(UUID.randomUUID()).build();
            ResetToken resetToken = ResetToken.builder()
                    .id(UUID.randomUUID())
                    .user(user)
                    .tokenHash("hashed-token")
                    .expiresAt(Instant.now().plus(1, ChronoUnit.HOURS))
                    .build();

            when(tokenUtils.hashOpaqueToken("raw-reset-token")).thenReturn("hashed-token");
            when(resetTokenRepository.findByTokenHash("hashed-token")).thenReturn(Optional.of(resetToken));
            when(passwordUtils.hashPassword("NewP@ss1!")).thenReturn("$2a$12$newhash");
            when(userRepository.save(any())).thenReturn(user);

            ResetPasswordRequest req = new ResetPasswordRequest();
            req.setResetToken("raw-reset-token");
            req.setNewPassword("NewP@ss1!");

            assertThatCode(() -> authService.resetPassword(req)).doesNotThrowAnyException();
            verify(eventPublisher).publishPasswordReset(user.getId());
        }

        @Test
        @DisplayName("should throw GONE on expired reset token")
        void shouldThrowGoneOnExpiredToken() {
            User user = User.builder().id(UUID.randomUUID()).build();
            ResetToken expiredToken = ResetToken.builder()
                    .id(UUID.randomUUID())
                    .user(user)
                    .tokenHash("hashed-expired")
                    .expiresAt(Instant.now().minus(1, ChronoUnit.HOURS)) // expired
                    .build();

            when(tokenUtils.hashOpaqueToken("expired-token")).thenReturn("hashed-expired");
            when(resetTokenRepository.findByTokenHash("hashed-expired")).thenReturn(Optional.of(expiredToken));

            ResetPasswordRequest req = new ResetPasswordRequest();
            req.setResetToken("expired-token");
            req.setNewPassword("NewP@ss1!");

            assertThatThrownBy(() -> authService.resetPassword(req))
                    .isInstanceOf(AuthException.class)
                    .hasMessageContaining("expired");
        }

        @Test
        @DisplayName("should throw UNAUTHORIZED on already-used reset token")
        void shouldThrowOnAlreadyUsedToken() {
            User user = User.builder().id(UUID.randomUUID()).build();
            ResetToken usedToken = ResetToken.builder()
                    .id(UUID.randomUUID())
                    .user(user)
                    .tokenHash("hashed-used")
                    .expiresAt(Instant.now().plus(1, ChronoUnit.HOURS))
                    .usedAt(Instant.now().minus(5, ChronoUnit.MINUTES)) // already used
                    .build();

            when(tokenUtils.hashOpaqueToken("used-token")).thenReturn("hashed-used");
            when(resetTokenRepository.findByTokenHash("hashed-used")).thenReturn(Optional.of(usedToken));

            ResetPasswordRequest req = new ResetPasswordRequest();
            req.setResetToken("used-token");
            req.setNewPassword("NewP@ss1!");

            assertThatThrownBy(() -> authService.resetPassword(req))
                    .isInstanceOf(AuthException.class);
        }
    }
}
