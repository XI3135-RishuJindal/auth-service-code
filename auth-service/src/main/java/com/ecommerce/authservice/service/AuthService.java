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
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthService {

    private final UserRepository userRepository;
    private final ResetTokenRepository resetTokenRepository;
    private final AuditLogRepository auditLogRepository;
    private final PasswordUtils passwordUtils;
    private final TokenUtils tokenUtils;
    private final TokenService tokenService;
    private final UserEventPublisher eventPublisher;
    private final JwtProperties jwtProperties;

    @Value("${rate-limit.login.max-attempts:5}")
    private int maxLoginAttempts;

    private final Counter authLoginTotal;
    private final Counter authLoginFailuresTotal;
    private final Counter userRegistrationTotal;

    /**
     * Register a new user account.
     * AC-01: A new user can register with valid credentials.
     */
    @Transactional
    public UserResponse register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
            throw AuthException.emailAlreadyExists();
        }

        String passwordHash = passwordUtils.hashPassword(request.getPassword());

        User user = User.builder()
                .email(request.getEmail().toLowerCase().trim())
                .passwordHash(passwordHash)
                .firstName(request.getFirstName())
                .lastName(request.getLastName())
                .role(UserRole.CUSTOMER)
                .status(UserStatus.ACTIVE)
                .emailVerified(false)
                .build();

        User saved = userRepository.save(user);
        userRegistrationTotal.increment();

        // Publish event asynchronously (ADR-03: non-blocking)
        eventPublisher.publishUserRegistered(saved.getId(), saved.getEmail(), saved.getRole().name());

        log.info("User registered: userId={}", saved.getId());
        return toUserResponse(saved);
    }

    /**
     * Authenticate a user and issue OAuth2 tokens.
     * AC-02: A registered user can log in and receive a valid access + refresh token.
     */
    @Transactional
    public AuthResponse login(LoginRequest request, String ipAddress) {
        authLoginTotal.increment();

        User user = userRepository.findByEmail(request.getEmail().toLowerCase().trim())
                .orElseThrow(AuthException::invalidCredentials);

        if (user.isLocked()) {
            authLoginFailuresTotal.increment();
            throw AuthException.accountLocked();
        }

        if (!user.isActive()) {
            authLoginFailuresTotal.increment();
            throw AuthException.accountNotActive();
        }

        if (!passwordUtils.verifyPassword(request.getPassword(), user.getPasswordHash())) {
            authLoginFailuresTotal.increment();
            handleFailedLogin(user, ipAddress);
            throw AuthException.invalidCredentials();
        }

        // Successful login — reset failed count
        user.resetFailedLogin();
        user.setStatus(UserStatus.ACTIVE);
        userRepository.save(user);

        String accessToken = tokenService.generateAccessToken(user);
        String refreshToken = tokenService.generateRefreshToken(user);

        recordAuditLog(user.getId(), "LOGIN_SUCCESS", ipAddress, null);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .expiresIn(tokenService.getAccessTokenTtlSeconds())
                .build();
    }

    /**
     * Revoke refresh token (logout).
     * AC-04: An access token can be revoked (logout).
     */
    @Transactional
    public void logout(String rawRefreshToken) {
        tokenService.revokeRefreshToken(rawRefreshToken);
        log.debug("Refresh token revoked");
    }

    /**
     * Exchange a valid refresh token for a new access token.
     * AC-03: A valid access token can be refreshed before expiry.
     */
    @Transactional
    public AuthResponse refreshTokens(String rawRefreshToken) {
        TokenService.RefreshRotationResult result = tokenService.rotateRefreshToken(rawRefreshToken);
        return AuthResponse.builder()
                .accessToken(result.accessToken())
                .refreshToken(result.refreshToken())
                .expiresIn(tokenService.getAccessTokenTtlSeconds())
                .build();
    }

    /**
     * Initiate a password reset by generating a reset token and publishing a Kafka event.
     * Always returns 202 to prevent email enumeration.
     * AC-07: A user can request a password reset via email.
     */
    @Transactional
    public void requestPasswordReset(String email) {
        userRepository.findByEmail(email.toLowerCase().trim()).ifPresent(user -> {
            String rawToken = tokenUtils.generateOpaqueToken();
            String tokenHash = tokenUtils.hashOpaqueToken(rawToken);
            Instant expiresAt = Instant.now().plus(jwtProperties.getResetTokenTtlHours(), ChronoUnit.HOURS);

            ResetToken resetToken = ResetToken.builder()
                    .user(user)
                    .tokenHash(tokenHash)
                    .expiresAt(expiresAt)
                    .build();
            resetTokenRepository.save(resetToken);

            // Downstream email service consumes this event from Kafka
            eventPublisher.publishPasswordResetRequested(user.getId());
            log.info("Password reset requested for userId={}", user.getId());
        });
    }

    /**
     * Complete password reset with a valid reset token.
     * AC-08: A user can complete a password reset with a valid token.
     */
    @Transactional
    public void resetPassword(ResetPasswordRequest request) {
        String tokenHash = tokenUtils.hashOpaqueToken(request.getResetToken());
        ResetToken resetToken = resetTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(AuthException::tokenInvalid);

        if (!resetToken.isValid()) {
            if (resetToken.isExpired()) throw AuthException.tokenExpired();
            throw AuthException.tokenInvalid();
        }

        User user = resetToken.getUser();
        user.setPasswordHash(passwordUtils.hashPassword(request.getNewPassword()));
        userRepository.save(user);

        resetTokenRepository.markUsed(resetToken.getId(), Instant.now());
        eventPublisher.publishPasswordReset(user.getId());

        log.info("Password reset completed for userId={}", user.getId());
    }

    /**
     * Verify email address with a verification token.
     */
    @Transactional
    public void verifyEmail(String rawToken) {
        String tokenHash = tokenUtils.hashOpaqueToken(rawToken);
        ResetToken resetToken = resetTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(AuthException::tokenInvalid);

        if (!resetToken.isValid()) {
            throw AuthException.tokenInvalid();
        }

        User user = resetToken.getUser();
        user.setEmailVerified(true);
        user.setStatus(UserStatus.ACTIVE);
        userRepository.save(user);

        resetTokenRepository.markUsed(resetToken.getId(), Instant.now());
        eventPublisher.publishUserVerified(user.getId());
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private void handleFailedLogin(User user, String ipAddress) {
        user.incrementFailedLogin();
        if (user.getFailedLoginCount() >= maxLoginAttempts) {
            Instant lockUntil = Instant.now().plus(15, ChronoUnit.MINUTES);
            user.lockAccount(lockUntil);
            eventPublisher.publishUserLocked(user.getId(), lockUntil);
            log.warn("Account locked due to too many failed attempts: userId={}", user.getId());
        }
        userRepository.save(user);
        recordAuditLog(user.getId(), "LOGIN_FAILURE", ipAddress, Map.of("failedCount", user.getFailedLoginCount()));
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
