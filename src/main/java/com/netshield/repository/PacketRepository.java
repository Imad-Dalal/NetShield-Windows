package com.netshield.repository;

import com.netshield.entity.PacketEntity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;

@Repository
public interface PacketRepository extends JpaRepository<PacketEntity, Long> {

    @Query("SELECT p FROM PacketEntity p WHERE p.timestamp BETWEEN :start AND :end ORDER BY p.timestamp DESC")
    Page<PacketEntity> findByDateRange(@Param("start") Instant start, @Param("end") Instant end, Pageable pageable);

    @Query("SELECT p FROM PacketEntity p WHERE p.srcIp = :ip ORDER BY p.timestamp DESC")
    Page<PacketEntity> findBySourceIp(@Param("ip") String ip, Pageable pageable);

    @Query("SELECT p FROM PacketEntity p WHERE p.dstIp = :ip ORDER BY p.timestamp DESC")
    Page<PacketEntity> findByDestinationIp(@Param("ip") String ip, Pageable pageable);

    @Query("SELECT p FROM PacketEntity p WHERE p.dstPort = :port ORDER BY p.timestamp DESC")
    Page<PacketEntity> findByDestinationPort(@Param("port") int port, Pageable pageable);

    @Query("SELECT COUNT(p) FROM PacketEntity p WHERE p.timestamp BETWEEN :start AND :end")
    long countByDateRange(@Param("start") Instant start, @Param("end") Instant end);

    @Query("SELECT SUM(p.payloadSize) FROM PacketEntity p WHERE p.timestamp BETWEEN :start AND :end")
    Long sumPayloadByDateRange(@Param("start") Instant start, @Param("end") Instant end);

    @Query("SELECT COUNT(p) FROM PacketEntity p WHERE p.protocol = 6 AND p.timestamp BETWEEN :start AND :end")
    long countTcpByDateRange(@Param("start") Instant start, @Param("end") Instant end);

    @Query("SELECT p.dstPort, COUNT(p) FROM PacketEntity p WHERE p.srcIp = :ip AND p.timestamp BETWEEN :start AND :end GROUP BY p.dstPort")
    java.util.List<Object[]> findDistinctPortsBySourceIp(@Param("ip") String ip, @Param("start") Instant start, @Param("end") Instant end);

    @Query("SELECT COUNT(p) FROM PacketEntity p WHERE p.timestamp >= :since")
    long countSince(@Param("since") Instant since);
}
