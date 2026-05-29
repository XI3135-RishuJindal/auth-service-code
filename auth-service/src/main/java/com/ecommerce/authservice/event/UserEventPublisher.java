package com.ecommerce.authservice.event;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Publishes user lifecycle events to Kafka topic `user-events` asynchronously.
 * Per ADR-03: non-blocking — HTTP response is never delayed by Kafka.
 * Events: user.registered, user.updated, user.deleted, user.roles_changed,
 *         user.password_reset_requested, user.password_reset, user.verified,
 *         user.locked, user.password_changed.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class UserEventPublisher {

    private final KafkaTemplate<String, Object> kafkaTemplate;

    @Value("${kafka.topic.user-events:user-events}")
    private String userEventsTopic;

    @Async
    public void publishUserRegistered(UUID userId, String email, String role) {
        publish("user.registered", userId, Map.of(
                "userId", userId.toString(),
                "email", email,
                "role", role,
                "timestamp", Instant.now().toString()
        ));
    }

    @Async
    public void publishUserUpdated(UUID userId, java.util.List<String> changedFields) {
        publish("user.updated", userId, Map.of(
                "userId", userId.toString(),
                "changedFields", changedFields,
                "timestamp", Instant.now().toString()
        ));
    }

    @Async
    public void publishUserDeleted(UUID userId, Instant scheduledPurgeAt) {
        publish("user.deleted", userId, Map.of(
                "userId", userId.toString(),
                "scheduledPurgeAt", scheduledPurgeAt.toString(),
                "timestamp", Instant.now().toString()
        ));
    }

    @Async
    public void publishUserVerified(UUID userId) {
        publish("user.verified", userId, Map.of(
                "userId", userId.toString(),
                "timestamp", Instant.now().toString()
        ));
    }

    @Async
    public void publishUserLocked(UUID userId, Instant lockoutUntil) {
        publish("user.locked", userId, Map.of(
                "userId", userId.toString(),
                "lockoutUntil", lockoutUntil.toString(),
                "timestamp", Instant.now().toString()
        ));
    }

    @Async
    public void publishPasswordChanged(UUID userId) {
        publish("user.password_changed", userId, Map.of(
                "userId", userId.toString(),
                "timestamp", Instant.now().toString()
        ));
    }

    @Async
    public void publishPasswordResetRequested(UUID userId) {
        publish("user.password_reset_requested", userId, Map.of(
                "userId", userId.toString(),
                "timestamp", Instant.now().toString()
        ));
    }

    @Async
    public void publishPasswordReset(UUID userId) {
        publish("user.password_reset", userId, Map.of(
                "userId", userId.toString(),
                "timestamp", Instant.now().toString()
        ));
    }

    private void publish(String eventType, UUID userId, Map<String, Object> payload) {
        Map<String, Object> event = new HashMap<>(payload);
        event.put("eventType", eventType);
        event.put("correlationId", UUID.randomUUID().toString());

        kafkaTemplate.send(userEventsTopic, userId.toString(), event)
                .whenComplete((result, ex) -> {
                    if (ex != null) {
                        // Non-blocking: log error but do NOT fail the HTTP request
                        log.error("Failed to publish Kafka event [{}] for userId={}: {}",
                                eventType, userId, ex.getMessage());
                    } else {
                        log.debug("Published Kafka event [{}] for userId={}", eventType, userId);
                    }
                });
    }
}
