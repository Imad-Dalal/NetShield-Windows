package com.netshield.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "traffic_stats")
public class TrafficStatsEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "recorded_at", nullable = false)
    private Instant recordedAt;

    @Column(name = "packets_per_sec")
    private long packetsPerSec;

    @Column(name = "bytes_per_sec")
    private long bytesPerSec;

    @Column(name = "tcp_count")
    private long tcpCount;

    @Column(name = "udp_count")
    private long udpCount;

    @Column(name = "icmp_count")
    private long icmpCount;

    public TrafficStatsEntity() {
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Instant getRecordedAt() {
        return recordedAt;
    }

    public void setRecordedAt(Instant recordedAt) {
        this.recordedAt = recordedAt;
    }

    public long getPacketsPerSec() {
        return packetsPerSec;
    }

    public void setPacketsPerSec(long packetsPerSec) {
        this.packetsPerSec = packetsPerSec;
    }

    public long getBytesPerSec() {
        return bytesPerSec;
    }

    public void setBytesPerSec(long bytesPerSec) {
        this.bytesPerSec = bytesPerSec;
    }

    public long getTcpCount() {
        return tcpCount;
    }

    public void setTcpCount(long tcpCount) {
        this.tcpCount = tcpCount;
    }

    public long getUdpCount() {
        return udpCount;
    }

    public void setUdpCount(long udpCount) {
        this.udpCount = udpCount;
    }

    public long getIcmpCount() {
        return icmpCount;
    }

    public void setIcmpCount(long icmpCount) {
        this.icmpCount = icmpCount;
    }
}
