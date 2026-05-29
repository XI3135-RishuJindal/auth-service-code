package com.ecommerce.authservice.security;

import com.ecommerce.authservice.domain.exception.AuthException;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory rate limiter for login endpoint.
 * Spec: max 5 failures per 15 minutes per IP (defense in depth alongside Kong).
 * Uses Bucket4j token-bucket algorithm.
 */
@Service
@Slf4j
public class RateLimitService {

    private final ConcurrentHashMap<String, Bucket> buckets = new ConcurrentHashMap<>();

    @Value("${rate-limit.login.max-attempts:5}")
    private int maxAttempts;

    @Value("${rate-limit.login.window-minutes:15}")
    private int windowMinutes;

    /**
     * Check if the given IP is rate-limited for login.
     * Throws 429 if the bucket is exhausted.
     */
    public void checkLoginRateLimit(String ipAddress) {
        Bucket bucket = buckets.computeIfAbsent(ipAddress, this::createBucket);
        if (!bucket.tryConsume(1)) {
            log.warn("Rate limit exceeded for IP: {}", ipAddress);
            throw new com.ecommerce.authservice.domain.exception.AuthException(
                    "RATE_LIMIT_EXCEEDED",
                    "Too many login attempts. Please try again later.",
                    org.springframework.http.HttpStatus.TOO_MANY_REQUESTS
            );
        }
    }

    private Bucket createBucket(String ip) {
        Bandwidth limit = Bandwidth.builder()
                .capacity(maxAttempts)
                .refillIntervally(maxAttempts, Duration.ofMinutes(windowMinutes))
                .build();
        return Bucket.builder().addLimit(limit).build();
    }
}
