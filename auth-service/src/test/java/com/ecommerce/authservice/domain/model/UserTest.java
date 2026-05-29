package com.ecommerce.authservice.domain.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.assertj.core.api.Assertions.*;

@DisplayName("User Domain Model Unit Tests")
class UserTest {

    @Test
    @DisplayName("isLocked() should return false for ACTIVE user with no lockout")
    void shouldReturnFalseForActiveUser() {
        User user = User.builder()
                .status(UserStatus.ACTIVE)
                .build();
        assertThat(user.isLocked()).isFalse();
    }

    @Test
    @DisplayName("isLocked() should return true for LOCKED status")
    void shouldReturnTrueForLockedStatus() {
        User user = User.builder()
                .status(UserStatus.LOCKED)
                .build();
        assertThat(user.isLocked()).isTrue();
    }

    @Test
    @DisplayName("isLocked() should return true when lockoutUntil is in the future")
    void shouldReturnTrueWhenLockoutUntilInFuture() {
        User user = User.builder()
                .status(UserStatus.ACTIVE)
                .lockoutUntil(Instant.now().plus(10, ChronoUnit.MINUTES))
                .build();
        assertThat(user.isLocked()).isTrue();
    }

    @Test
    @DisplayName("isLocked() should return false when lockoutUntil is in the past")
    void shouldReturnFalseWhenLockoutUntilInPast() {
        User user = User.builder()
                .status(UserStatus.ACTIVE)
                .lockoutUntil(Instant.now().minus(5, ChronoUnit.MINUTES))
                .build();
        assertThat(user.isLocked()).isFalse();
    }

    @Test
    @DisplayName("incrementFailedLogin() should increase counter by 1")
    void shouldIncrementFailedLoginCounter() {
        User user = User.builder().failedLoginCount(2).build();
        user.incrementFailedLogin();
        assertThat(user.getFailedLoginCount()).isEqualTo(3);
    }

    @Test
    @DisplayName("resetFailedLogin() should zero counter and clear lockout")
    void shouldResetFailedLoginCounter() {
        User user = User.builder()
                .failedLoginCount(4)
                .lockoutUntil(Instant.now().plus(5, ChronoUnit.MINUTES))
                .build();
        user.resetFailedLogin();
        assertThat(user.getFailedLoginCount()).isZero();
        assertThat(user.getLockoutUntil()).isNull();
    }

    @Test
    @DisplayName("lockAccount() should set status to LOCKED and set lockoutUntil")
    void shouldLockAccount() {
        User user = User.builder().status(UserStatus.ACTIVE).build();
        Instant lockUntil = Instant.now().plus(15, ChronoUnit.MINUTES);
        user.lockAccount(lockUntil);
        assertThat(user.getStatus()).isEqualTo(UserStatus.LOCKED);
        assertThat(user.getLockoutUntil()).isEqualTo(lockUntil);
    }
}
