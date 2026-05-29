package com.ecommerce.authservice.util;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Password utility using BCrypt with cost factor 12 (spec requirement: cost >= 12).
 */
@Component
public class PasswordUtils {

    private static final int BCRYPT_COST = 12;
    private final BCryptPasswordEncoder encoder;

    public PasswordUtils() {
        this.encoder = new BCryptPasswordEncoder(BCRYPT_COST);
    }

    /**
     * Hash a plaintext password using BCrypt (cost factor 12).
     */
    public String hashPassword(String plaintext) {
        return encoder.encode(plaintext);
    }

    /**
     * Compare a plaintext password against a stored BCrypt hash.
     */
    public boolean verifyPassword(String plaintext, String hash) {
        return encoder.matches(plaintext, hash);
    }
}
