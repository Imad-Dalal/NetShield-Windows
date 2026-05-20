package com.netshield.repository;

import com.netshield.entity.BlacklistEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface BlacklistRepository extends JpaRepository<BlacklistEntity, Long> {

    @Query("SELECT b FROM BlacklistEntity b WHERE b.active = true ORDER BY b.blockedAt DESC")
    List<BlacklistEntity> findActive();

    Optional<BlacklistEntity> findByIpAddressAndActiveTrue(String ipAddress);

    @Query("SELECT b FROM BlacklistEntity b WHERE b.ipAddress = :ip AND b.active = true")
    Optional<BlacklistEntity> findActiveByIp(@Param("ip") String ip);

    @Query("SELECT COUNT(b) FROM BlacklistEntity b WHERE b.active = true")
    long countActive();

    boolean existsByIpAddressAndActiveTrue(String ipAddress);
}
