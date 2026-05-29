package com.ecommerce.authservice.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.boot.availability.ApplicationAvailability;
import org.springframework.boot.availability.LivenessState;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.sql.DataSource;
import java.sql.Connection;
import java.util.Map;

/**
 * Health Controller — liveness and readiness probes for Kubernetes.
 * FR-14: Service MUST expose /health/ready and /health/live probes.
 *
 * GET /health/live   — liveness probe (is the process alive?)
 * GET /health/ready  — readiness probe (is the service ready to serve traffic? checks DB)
 */
@RestController
@RequestMapping("/health")
@RequiredArgsConstructor
public class HealthController {

    private final DataSource dataSource;
    private final ApplicationAvailability applicationAvailability;

    /**
     * GET /health/live
     * Returns 200 if the application process is alive.
     */
    @GetMapping("/live")
    public ResponseEntity<Map<String, String>> liveness() {
        LivenessState liveness = applicationAvailability.getLivenessState();
        if (liveness == LivenessState.CORRECT) {
            return ResponseEntity.ok(Map.of("status", "UP"));
        }
        return ResponseEntity.status(503).body(Map.of("status", "DOWN"));
    }

    /**
     * GET /health/ready
     * Returns 200 if the service is ready (DB connectivity check).
     * Returns 503 if DB is unreachable.
     */
    @GetMapping("/ready")
    public ResponseEntity<Map<String, String>> readiness() {
        try (Connection conn = dataSource.getConnection()) {
            if (conn.isValid(2)) {
                ReadinessState readiness = applicationAvailability.getReadinessState();
                if (readiness == ReadinessState.ACCEPTING_TRAFFIC) {
                    return ResponseEntity.ok(Map.of("status", "UP", "db", "UP"));
                }
            }
        } catch (Exception e) {
            return ResponseEntity.status(503)
                    .body(Map.of("status", "DOWN", "db", "UNREACHABLE"));
        }
        return ResponseEntity.status(503).body(Map.of("status", "DOWN"));
    }
}
