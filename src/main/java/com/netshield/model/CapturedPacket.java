package com.netshield.model;

import java.time.Instant;

public class CapturedPacket {

    private String srcIp;
    private String dstIp;
    private int srcPort;
    private int dstPort;
    private String tcpFlags;
    private int payloadSize;
    private int ttl;
    private Instant timestamp;
    private int protocol;
    private String protocolName;
    private byte icmpType;
    private byte icmpCode;

    public CapturedPacket() {
    }

    public CapturedPacket(String srcIp, String dstIp, int srcPort, int dstPort,
                          String tcpFlags, int payloadSize, int ttl, Instant timestamp, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.tcpFlags = tcpFlags;
        this.payloadSize = payloadSize;
        this.ttl = ttl;
        this.timestamp = timestamp;
        this.protocol = protocol;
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

    public Instant getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(Instant timestamp) {
        this.timestamp = timestamp;
    }

    public int getProtocol() {
        return protocol;
    }

    public void setProtocol(int protocol) {
        this.protocol = protocol;
    }

    public String getProtocolName() {
        return protocolName;
    }

    public void setProtocolName(String protocolName) {
        this.protocolName = protocolName;
    }

    public byte getIcmpType() {
        return icmpType;
    }

    public void setIcmpType(byte icmpType) {
        this.icmpType = icmpType;
    }

    public byte getIcmpCode() {
        return icmpCode;
    }

    public void setIcmpCode(byte icmpCode) {
        this.icmpCode = icmpCode;
    }

    public boolean hasSynFlag() {
        return tcpFlags != null && tcpFlags.contains("SYN") && !tcpFlags.contains("ACK");
    }

    public boolean isTcp() {
        return protocol == 6;
    }

    public boolean isIcmp() {
        return "ICMP".equalsIgnoreCase(protocolName);
    }

    public boolean isPingRequest() {
        return isIcmp() && icmpType == 8;
    }

    public boolean isPingReply() {
        return isIcmp() && icmpType == 0;
    }

    @Override
    public String toString() {
        return "CapturedPacket{" +
                "srcIp='" + srcIp + '\'' +
                ", dstIp='" + dstIp + '\'' +
                ", srcPort=" + srcPort +
                ", dstPort=" + dstPort +
                ", tcpFlags='" + tcpFlags + '\'' +
                ", payloadSize=" + payloadSize +
                ", ttl=" + ttl +
                ", timestamp=" + timestamp +
                ", protocol=" + protocol +
                ", protocolName='" + protocolName + '\'' +
                '}';
    }
}
