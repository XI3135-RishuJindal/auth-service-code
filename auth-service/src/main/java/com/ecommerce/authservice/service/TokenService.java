package com.ecommerce.authservice.service;

import com.ecommerce.authservice.config.JwtProperties;
import com.ecommerce.authservice.domain.exception.AuthException;
import com.ecommerce.authservice.domain.model.RefreshToken;
import com.ecommerce.authservice.domain.model.User;
import com.ecommerce.authservice.repository.RefreshTokenRepository;
import com.ecommerce.authservice.util.TokenUtils;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class TokenService {

    private final TokenUtils tokenUtils;
    private final JwtProperties jwtProperties;
    private final RefreshTokenRepository refreshTokenRepository;

    /**
     * Generate a signed RS256 JWT access token for the given user.
     */
    public String generateAccessToken(User user) {
        return tokenUtils.signAccessToken(user);
    }

    /**
     * Generate a new opaque refresh token, persist its hash to DB, and return the raw value.
     * The raw value is sent to the client; only the SHA-256 hash is stored.
     */
    @Transactional
    public String generateRefreshToken(User user) {
        String rawToken = tokenUtils.generateOpaqueToken();
        String tokenHash = tokenUtils.hashOpaqueToken(rawToken);
        Instant expiresAt = Instant.now().plus(jwtProperties.getRefreshTokenTtlDays(), ChronoUnit.DAYS);

        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .tokenHash(tokenHash)
                .expiresAt(expiresAt)
                .build();
        refreshTokenRepository.save(refreshToken);
        return rawToken;
    }

    /**
     * Verify an access token and return its claims.
     * Throws AuthException on invalid or expired token.
     */
    public Claims verifyAccessToken(String token) {
        try {
            return tokenUtils.verifyAccessToken(token);
        } catch (JwtException e) {
            throw AuthException.tokenInvalid();
        }
    }

    /**
     * Rotate a refresh token: revoke the old one, issue a new one.
     * Returns the new raw refresh token and a new access token.
     */
    @Transactional
    public RefreshRotationResult rotateRefreshToken(String rawRefreshToken) {
        String tokenHash = tokenUtils.hashOpaqueToken(rawRefreshToken);
        RefreshToken existing = refreshTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(AuthException::tokenInvalid);

        if (!existing.isValid()) {
            throw AuthException.tokenInvalid();
        }

        // Revoke old token
        refreshTokenRepository.revokeById(existing.getId());

        // Issue new tokens
        User user = existing.getUser();
        String newAccessToken = generateAccessToken(user);
        String newRawRefreshToken = generateRefreshToken(user);

        return new RefreshRotationResult(newAccessToken, newRawRefreshToken);
    }

    /**
     * Revoke a refresh token (logout).
     */
    @Transactional
    public void revokeRefreshToken(String rawRefreshToken) {
        String tokenHash = tokenUtils.hashOpaqueToken(rawRefreshToken);
        refreshTokenRepository.findByTokenHash(tokenHash)
                .ifPresent(rt -> refreshTokenRepository.revokeById(rt.getId()));
    }

    /**
     * Get the JWKS JSON for the /.well-known/jwks.json endpoint.
     */
    public Map<String, Object> getJwks() {
        return tokenUtils.buildJwks();
    }

    public long getAccessTokenTtlSeconds() {
        return tokenUtils.getAccessTokenTtlSeconds();
    }

    public record RefreshRotationResult(String accessToken, String refreshToken) {}
}
