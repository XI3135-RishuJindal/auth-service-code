package com.ecommerce.authservice.util;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

@DisplayName("PasswordUtils Unit Tests")
class PasswordUtilsTest {

    private final PasswordUtils passwordUtils = new PasswordUtils();

    @Test
    @DisplayName("hashPassword() should produce a BCrypt hash")
    void shouldProduceBcryptHash() {
        String hash = passwordUtils.hashPassword("P@ssw0rd!");
        assertThat(hash).startsWith("$2a$12$");
    }

    @Test
    @DisplayName("hashPassword() should produce different hashes for same input (salt)")
    void shouldProduceDifferentHashesForSameInput() {
        String hash1 = passwordUtils.hashPassword("P@ssw0rd!");
        String hash2 = passwordUtils.hashPassword("P@ssw0rd!");
        assertThat(hash1).isNotEqualTo(hash2);
    }

    @Test
    @DisplayName("verifyPassword() should return true for matching password")
    void shouldReturnTrueForMatchingPassword() {
        String hash = passwordUtils.hashPassword("P@ssw0rd!");
        assertThat(passwordUtils.verifyPassword("P@ssw0rd!", hash)).isTrue();
    }

    @Test
    @DisplayName("verifyPassword() should return false for wrong password")
    void shouldReturnFalseForWrongPassword() {
        String hash = passwordUtils.hashPassword("P@ssw0rd!");
        assertThat(passwordUtils.verifyPassword("WrongPass!", hash)).isFalse();
    }

    @Test
    @DisplayName("verifyPassword() should return false for empty password")
    void shouldReturnFalseForEmptyPassword() {
        String hash = passwordUtils.hashPassword("P@ssw0rd!");
        assertThat(passwordUtils.verifyPassword("", hash)).isFalse();
    }
}
