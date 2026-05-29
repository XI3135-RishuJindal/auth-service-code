package com.ecommerce.authservice.repository;

import com.ecommerce.authservice.domain.model.ResetToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ResetTokenRepository extends JpaRepository<ResetToken, UUID> {

    Optional<ResetToken> findByTokenHash(String tokenHash);

    @Modifying
    @Query("UPDATE ResetToken rt SET rt.usedAt = :now WHERE rt.id = :id")
    void markUsed(@Param("id") UUID id, @Param("now") Instant now);

    @Modifying
    @Query("DELETE FROM ResetToken rt WHERE rt.expiresAt < :now")
    void deleteExpired(@Param("now") Instant now);
}
