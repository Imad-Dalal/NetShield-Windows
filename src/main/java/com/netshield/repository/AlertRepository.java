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

    // ═══════════════════════════════════════════════════════════
    // SQL SERVER FEATURE: JOIN (T-SQL Jointures)
    // This file OWNS the JOIN feature.
    // ═══════════════════════════════════════════════════════════

    // JOIN: alerts joined with blacklist — returns alerts where src_ip is currently blacklisted
    @Query(value = """
        SELECT a.*
        FROM alerts a
        INNER JOIN blacklist b ON a.src_ip = b.ip_address
        WHERE b.is_active = 1
        ORDER BY a.created_at DESC
        """, nativeQuery = true)
    List<AlertEntity> findAlertsFromBlacklistedIPs();

    // JOIN: unresolved alerts with blacklist status for full attacker profile
    @Query(value = """
        SELECT
            a.id,
            a.alert_type,
            a.severity,
            a.src_ip,
            a.description,
            a.distinct_ports_count,
            a.created_at,
            a.resolved,
            b.blocked_at,
            b.reason AS block_reason
        FROM alerts a
        LEFT JOIN blacklist b
            ON a.src_ip = b.ip_address AND b.is_active = 1
        WHERE a.resolved = 0
        ORDER BY
            CASE a.severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH'     THEN 2
                WHEN 'MEDIUM'   THEN 3
                ELSE 4
            END,
            a.created_at DESC
        """, nativeQuery = true)
    List<Object[]> findUnresolvedAlertsWithBlacklistStatus();

    // ═══════════════════════════════════════════════════════════
    // SQL SERVER FEATURE: Subqueries (T-SQL Subqueries)
    // This file OWNS the Subquery feature.
    // ═══════════════════════════════════════════════════════════

    // SUBQUERY: find IPs that have high-severity alerts but are NOT blacklisted
    @Query(value = """
        SELECT DISTINCT a.src_ip
        FROM alerts a
        WHERE a.src_ip NOT IN (
            SELECT b.ip_address
            FROM blacklist b
            WHERE b.is_active = 1
        )
        AND a.severity IN ('HIGH', 'CRITICAL')
        AND a.resolved = 0
        """, nativeQuery = true)
    List<String> findHighSeverityUnblockedIPs();

    // SUBQUERY: find alerts where distinct_ports_count is above average for the given alert type
    @Query(value = """
        SELECT *
        FROM alerts
        WHERE distinct_ports_count > (
            SELECT AVG(CAST(distinct_ports_count AS FLOAT))
            FROM alerts
            WHERE alert_type = :alertType
        )
        ORDER BY distinct_ports_count DESC
        """, nativeQuery = true)
    List<AlertEntity> findAlertsAboveAveragePacketCount(
        @Param("alertType") String alertType);

    // SUBQUERY (correlated): find the most recent alert per IP
    @Query(value = """
        SELECT *
        FROM alerts a1
        WHERE a1.created_at = (
            SELECT MAX(a2.created_at)
            FROM alerts a2
            WHERE a2.src_ip = a1.src_ip
        )
        ORDER BY a1.created_at DESC
        """, nativeQuery = true)
    List<AlertEntity> findLatestAlertPerIP();
}
