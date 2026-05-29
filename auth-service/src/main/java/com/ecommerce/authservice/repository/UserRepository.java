package com.ecommerce.authservice.repository;

import com.ecommerce.authservice.domain.model.User;
import com.ecommerce.authservice.domain.model.UserRole;
import com.ecommerce.authservice.domain.model.UserStatus;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface UserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    @Query("SELECT u FROM User u WHERE u.status != 'DELETED' AND " +
           "(:search IS NULL OR LOWER(u.email) LIKE LOWER(CONCAT('%', :search, '%')) " +
           "OR LOWER(u.firstName) LIKE LOWER(CONCAT('%', :search, '%')) " +
           "OR LOWER(u.lastName) LIKE LOWER(CONCAT('%', :search, '%')))")
    Page<User> findAllActive(@Param("search") String search, Pageable pageable);

    @Modifying
    @Query("UPDATE User u SET u.status = :status, u.updatedAt = :now WHERE u.id = :id")
    void updateStatus(@Param("id") UUID id, @Param("status") UserStatus status, @Param("now") Instant now);

    @Modifying
    @Query("UPDATE User u SET u.role = :role, u.updatedAt = :now WHERE u.id = :id")
    void updateRole(@Param("id") UUID id, @Param("role") UserRole role, @Param("now") Instant now);

    @Modifying
    @Query("UPDATE User u SET u.deletedAt = :now, u.status = 'DELETED', " +
           "u.email = CONCAT('deleted_', u.id, '@deleted.invalid'), " +
           "u.firstName = 'DELETED', u.lastName = 'DELETED', u.phone = NULL, " +
           "u.updatedAt = :now WHERE u.id = :id")
    void anonymizeUser(@Param("id") UUID id, @Param("now") Instant now);
}
