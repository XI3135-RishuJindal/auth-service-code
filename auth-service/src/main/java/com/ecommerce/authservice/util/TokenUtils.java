package com.ecommerce.authservice.util;

import com.ecommerce.authservice.config.JwtProperties;
import com.ecommerce.authservice.domain.model.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.UUID;

/**
 * JWT and opaque token utilities.
 * - Access tokens: RS256-signed JWT, 15-minute TTL.
 * - Refresh / reset tokens: cryptographically random UUIDs, stored as SHA-256 hashes.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class TokenUtils {

    private final JwtProperties jwtProperties;
    private final PrivateKey jwtPrivateKey;
    private final PublicKey jwtPublicKey;

    /**
     * Sign an RS256 JWT access token for the given user.
     * Claims: sub (userId), email, role, iat, exp.
     */
    public String signAccessToken(User user) {
        Instant now = Instant.now();
        Instant expiry = now.plusSeconds(jwtProperties.getAccessTokenTtlMinutes() * 60L);

        return Jwts.builder()
                .subject(user.getId().toString())
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(jwtPrivateKey, Jwts.SIG.RS256)
                .compact();
    }

    /**
     * Verify and decode an RS256 JWT access token.
     * Throws JwtException on invalid / expired token.
     */
    public Claims verifyAccessToken(String token) {
        return Jwts.parser()
                .verifyWith(jwtPublicKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    /**
     * Generate a cryptographically random opaque token (UUID v4 as raw string).
     */
    public String generateOpaqueToken() {
        return UUID.randomUUID().toString().replace("-", "") + UUID.randomUUID().toString().replace("-", "");
    }

    /**
     * Hash an opaque token with SHA-256 for safe DB storage.
     * Never store the raw token in the database.
     */
    public String hashOpaqueToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }

    /**
     * Return the access token TTL in seconds (for the response expiresIn field).
     */
    public long getAccessTokenTtlSeconds() {
        return jwtProperties.getAccessTokenTtlMinutes() * 60L;
    }

    /**
     * Build a JWKS JSON object for the /.well-known/jwks.json endpoint.
     */
    public java.util.Map<String, Object> buildJwks() {
        java.security.interfaces.RSAPublicKey rsaPublicKey =
                (java.security.interfaces.RSAPublicKey) jwtPublicKey;

        String n = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(rsaPublicKey.getModulus().toByteArray());
        String e = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(rsaPublicKey.getPublicExponent().toByteArray());

        java.util.Map<String, Object> key = new java.util.LinkedHashMap<>();
        key.put("kty", "RSA");
        key.put("use", "sig");
        key.put("alg", "RS256");
        key.put("kid", "auth-service-key-1");
        key.put("n", n);
        key.put("e", e);

        return java.util.Map.of("keys", java.util.List.of(key));
    }
}
