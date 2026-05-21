package com.netshield.repository;

import com.netshield.entity.AlertEntity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

@Repository
public interface AlertRepository extends JpaRepository<AlertEntity, Long> {

    @Query("SELECT a FROM AlertEntity a WHERE a.resolved = false ORDER BY a.timestamp DESC")
    Page<AlertEntity> findUnresolved(Pageable pageable);

    @Query("SELECT a FROM AlertEntity a WHERE a.resolved = false")
    List<AlertEntity> findAllUnresolved();

    @Query("SELECT a FROM AlertEntity a WHERE a.severity = :severity ORDER BY a.timestamp DESC")
    Page<AlertEntity> findBySeverity(@Param("severity") String severity, Pageable pageable);

    @Query("SELECT a FROM AlertEntity a WHERE a.timestamp BETWEEN :start AND :end ORDER BY a.timestamp DESC")
    Page<AlertEntity> findByDateRange(@Param("start") Instant start, @Param("end") Instant end, Pageable pageable);

    @Query("SELECT a FROM AlertEntity a WHERE a.sourceIp = :ip ORDER BY a.timestamp DESC")
    Page<AlertEntity> findBySourceIp(@Param("ip") String ip, Pageable pageable);

    @Query("SELECT a FROM AlertEntity a WHERE a.sourceIp = :ip AND a.resolved = false")
    List<AlertEntity> findBySourceIpUnresolved(@Param("ip") String ip);

    @Query("SELECT a FROM AlertEntity a WHERE a.severity = :severity AND a.resolved = false")
    List<AlertEntity> findBySeverityUnresolved(@Param("severity") String severity);

    @Query("SELECT COUNT(a) FROM AlertEntity a WHERE a.resolved = false")
    long countUnresolved();

    @Query("SELECT a.severity, COUNT(a) FROM AlertEntity a GROUP BY a.severity")
    List<Object[]> countBySeverity();

    @Query("SELECT COUNT(a) FROM AlertEntity a WHERE a.timestamp BETWEEN :start AND :end")
    long countByDateRange(@Param("start") Instant start, @Param("end") Instant end);

    @Query("SELECT a.sourceIp, COUNT(a) FROM AlertEntity a WHERE a.resolved = false GROUP BY a.sourceIp ORDER BY COUNT(a) DESC")
    List<Object[]> topAlertSourceIps();

    @Query("SELECT a.alertType, COUNT(a) FROM AlertEntity a GROUP BY a.alertType")
    List<Object[]> countByAlertType();
}
