package com.netshield.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "packets")
public class PacketEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "src_ip", nullable = false)
    private String srcIp;

    @Column(name = "dst_ip", nullable = false)
    private String dstIp;

    @Column(name = "src_port")
    private int srcPort;

    @Column(name = "dst_port")
    private int dstPort;

    @Column(name = "tcp_flags")
    private String tcpFlags;

    @Column(name = "payload_size")
    private int payloadSize;

    @Column(name = "ttl")
    private int ttl;

    @Column(name = "protocol")
    private int protocol;

    @Column(name = "timestamp", nullable = false)
    private Instant timestamp;

    public PacketEntity() {
    }

    public PacketEntity(String srcIp, String dstIp, int srcPort, int dstPort,
                        String tcpFlags, int payloadSize, int ttl, int protocol, Instant timestamp) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.tcpFlags = tcpFlags;
        this.payloadSize = payloadSize;
        this.ttl = ttl;
        this.protocol = protocol;
        this.timestamp = timestamp;
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getSrcIp() {
        return srcIp;
    }

    public void setSrcIp(String srcIp) {
        this.srcIp = srcIp;
    }

    public String getDstIp() {
        return dstIp;
    }

    public void setDstIp(String dstIp) {
        this.dstIp = dstIp;
    }

    public int getSrcPort() {
        return srcPort;
    }

    public void setSrcPort(int srcPort) {
        this.srcPort = srcPort;
    }

    public int getDstPort() {
        return dstPort;
    }

    public void setDstPort(int dstPort) {
        this.dstPort = dstPort;
    }

    public String getTcpFlags() {
        return tcpFlags;
    }

    public void setTcpFlags(String tcpFlags) {
        this.tcpFlags = tcpFlags;
    }

    public int getPayloadSize() {
        return payloadSize;
    }

    public void setPayloadSize(int payloadSize) {
        this.payloadSize = payloadSize;
    }

    public int getTtl() {
        return ttl;
    }

    public void setTtl(int ttl) {
        this.ttl = ttl;
    }

    public int getProtocol() {
        return protocol;
    }

    public void setProtocol(int protocol) {
        this.protocol = protocol;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(Instant timestamp) {
        this.timestamp = timestamp;
    }
}
