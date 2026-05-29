package com.ecommerce.authservice.controller;

import com.ecommerce.authservice.service.TokenService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * JWKS Controller — exposes the RS256 public key set for downstream JWT verification.
 * GET /.well-known/jwks.json
 *
 * FR-05: Service MUST expose /.well-known/jwks.json for public key distribution.
 */
@RestController
@RequiredArgsConstructor
public class JwksController {

    private final TokenService tokenService;

    /**
     * GET /.well-known/jwks.json
     * Returns the RSA public key set. Cached for 1 hour.
     */
    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> getJwks() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(1, TimeUnit.HOURS))
                .body(tokenService.getJwks());
    }
}
