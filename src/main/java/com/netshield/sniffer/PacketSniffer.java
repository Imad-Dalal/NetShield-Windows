package com.netshield.sniffer;

import com.netshield.model.CapturedPacket;
import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;

@Component
public class PacketSniffer {

    private static final Logger log = LoggerFactory.getLogger(PacketSniffer.class);

    private BlockingQueue<CapturedPacket> packetQueue;

    @Value("${netshield.capture.interface:}")
    private String configuredInterface;

    @Value("${netshield.capture.snaplen:65536}")
    private int snapshotLength;

    @Value("${netshield.capture.timeout-ms:50}")
    private int readTimeout;

    @Value("${netshield.capture.queue-capacity:50000}")
    private int queueCapacity;

    private PcapHandle handle;
    private Thread captureThread;
    private volatile boolean running = false;
    private final AtomicLong totalPacketsSeen = new AtomicLong(0);
    private final AtomicLong tcpPacketsParsed = new AtomicLong(0);
    private final AtomicLong lastPacketTime = new AtomicLong(0);

    @PostConstruct
    public void init() {
        packetQueue = new LinkedBlockingQueue<>(queueCapacity);
        startCapture();
    }

    @PreDestroy
    public void shutdown() {
        stopCapture();
    }

    public void startCapture() {
        if (running) {
            log.warn("Packet sniffer is already running");
            return;
        }
        running = true;
        captureThread = new Thread(this::captureLoop, "PacketSniffer-Daemon");
        captureThread.setDaemon(true);
        captureThread.start();
        log.info("Packet sniffer starting on interface: {}", configuredInterface.isEmpty() ? "(auto-select)" : configuredInterface);
    }

    public void stopCapture() {
        running = false;
        if (handle != null) {
            try {
                handle.breakLoop();
            } catch (NotOpenException e) {
                log.debug("Handle already closed: {}", e.getMessage());
            }
        }
        if (captureThread != null) {
            captureThread.interrupt();
        }
        log.info("Packet sniffer stopped. Total seen: {}, TCP parsed: {}", totalPacketsSeen.get(), tcpPacketsParsed.get());
    }

    public void restart() {
        log.warn("PacketSniffer: restart() called");
        stopCapture();
        try {
            Thread.sleep(1000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        running = false;
        startCapture();
    }

    private void captureLoop() {
        while (running) {
            PcapNetworkInterface nif = findNetworkInterface();
            if (nif == null) {
                log.error("No suitable network interface found. Retrying in 3 seconds...");
                try {
                    Thread.sleep(3000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                continue;
            }

            log.info("Opening interface: {} ({})", nif.getName(), nif.getDescription());

            try {
                handle = nif.openLive(snapshotLength, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, readTimeout);
            } catch (PcapNativeException e) {
                log.error("Failed to open network interface: {}", e.getMessage());
                try {
                    Thread.sleep(3000);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
                continue;
            }

            log.info("Capture handle opened — snaplen={}, timeout={}ms, promiscuous=PROMISCUOUS, interface={}",
                    snapshotLength, readTimeout, nif.getName());

            PacketListener listener = packet -> {
                if (!running) return;

                totalPacketsSeen.incrementAndGet();
                lastPacketTime.set(System.currentTimeMillis());

                try {
                    CapturedPacket cp = parsePacket(packet);
                    if (cp != null) {
                        if (cp.isTcp()) {
                            tcpPacketsParsed.incrementAndGet();
                        }
                        boolean offered = packetQueue.offer(cp);
                        if (!offered && totalPacketsSeen.get() % 1000 == 0) {
                            log.warn("Packet queue full ({}), dropping packets. Queue size: {}", packetQueue.size(), packetQueue.remainingCapacity());
                        }
                    }
                } catch (Exception e) {
                    if (totalPacketsSeen.get() % 5000 == 0) {
                        log.debug("Error parsing packet: {}", e.getMessage());
                    }
                }
            };

            try {
                handle.loop(0, listener);
            } catch (PcapNativeException | NotOpenException | InterruptedException e) {
                if (running) {
                    log.warn("PacketSniffer restarting after error: {}", e.getMessage());
                }
            } finally {
                try {
                    if (handle != null) {
                        handle.close();
                    }
                } catch (Exception e) {
                    log.debug("Error closing handle: {}", e.getMessage());
                }
                handle = null;
            }

            if (running) {
                log.warn("PacketSniffer loop ended, restarting in 1 second...");
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    private PcapNetworkInterface findNetworkInterface() {
        List<PcapNetworkInterface> allDevs;
        try {
            allDevs = Pcaps.findAllDevs();
        } catch (PcapNativeException e) {
            log.error("Failed to list network interfaces: {}", e.getMessage());
            return null;
        }

        log.info("=== Available Pcap4J Network Interfaces ===");
        for (PcapNetworkInterface nif : allDevs) {
            log.info("  NAME: {}", nif.getName());
            log.info("  DESC: {}", nif.getDescription());
            if (nif.getAddresses() != null) {
                for (PcapAddress addr : nif.getAddresses()) {
                    if (addr.getAddress() != null) {
                        log.info("  ADDR: {}", addr.getAddress().getHostAddress());
                    }
                }
            }
            log.info("  ---");
        }

        String[] skipKeywords = {"virtualbox", "vmware", "hyper-v", "loopback", "wan miniport", "microsoft wi-fi direct"};

        if (!configuredInterface.isEmpty()) {
            for (PcapNetworkInterface nif : allDevs) {
                if (nif.getName().equalsIgnoreCase(configuredInterface)) {
                    log.info("Selected interface by exact name match: {} ({})", nif.getName(), nif.getDescription());
                    return nif;
                }
            }
            for (PcapNetworkInterface nif : allDevs) {
                if (nif.getDescription() != null &&
                    nif.getDescription().toLowerCase().contains(configuredInterface.toLowerCase())) {
                    log.info("Selected interface by description match: {} ({})", nif.getName(), nif.getDescription());
                    return nif;
                }
            }
            log.warn("Configured interface '{}' not found by name or description. Falling back to auto-select.", configuredInterface);
        }

        for (PcapNetworkInterface nif : allDevs) {
            String desc = nif.getDescription() != null ? nif.getDescription().toLowerCase() : "";
            boolean isVirtual = false;
            for (String keyword : skipKeywords) {
                if (desc.contains(keyword)) {
                    isVirtual = true;
                    break;
                }
            }
            if (isVirtual) continue;

            if (nif.getAddresses() != null) {
                for (PcapAddress addr : nif.getAddresses()) {
                    if (addr.getAddress() != null && !addr.getAddress().isLoopbackAddress()) {
                        log.info("Auto-selected first non-loopback interface: {} ({})", nif.getName(), nif.getDescription());
                        return nif;
                    }
                }
            }
        }

        if (!allDevs.isEmpty()) {
            PcapNetworkInterface first = allDevs.get(0);
            log.info("Fallback: selected first available interface: {} ({})", first.getName(), first.getDescription());
            return first;
        }

        log.error("No network interfaces found");
        return null;
    }

    public List<Map<String, Object>> getAvailableInterfaces() {
        List<Map<String, Object>> result = new ArrayList<>();
        try {
            List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();
            for (PcapNetworkInterface nif : allDevs) {
                Map<String, Object> iface = new LinkedHashMap<>();
                iface.put("name", nif.getName());
                iface.put("description", nif.getDescription());
                List<String> addresses = new ArrayList<>();
                if (nif.getAddresses() != null) {
                    for (PcapAddress addr : nif.getAddresses()) {
                        if (addr.getAddress() != null) {
                            addresses.add(addr.getAddress().getHostAddress());
                        }
                    }
                }
                iface.put("addresses", addresses);
                result.add(iface);
            }
        } catch (PcapNativeException e) {
            log.error("Failed to list interfaces for API: {}", e.getMessage());
        }
        return result;
    }

    private CapturedPacket parsePacket(Packet packet) {
        if (packet == null) return null;

        IpV4Packet ipPacket = packet.get(IpV4Packet.class);
        if (ipPacket == null) return null;

        IcmpV4CommonPacket icmpPacket = packet.get(IcmpV4CommonPacket.class);
        if (icmpPacket != null) {
            CapturedPacket cp = new CapturedPacket();
            cp.setSrcIp(ipPacket.getHeader().getSrcAddr().getHostAddress());
            cp.setDstIp(ipPacket.getHeader().getDstAddr().getHostAddress());
            cp.setProtocolName("ICMP");
            cp.setIcmpType(icmpPacket.getHeader().getType().value());
            cp.setIcmpCode(icmpPacket.getHeader().getCode().value());
            cp.setPayloadSize(icmpPacket.length());
            cp.setTimestamp(Instant.now());
            cp.setTtl(ipPacket.getHeader().getTtl() & 0xFF);
            cp.setProtocol(1);
            log.info("ICMP packet captured: {} -> {} type={} code={}",
                     cp.getSrcIp(), cp.getDstIp(), cp.getIcmpType(), cp.getIcmpCode());
            return cp;
        }

        TcpPacket tcpPacket = packet.get(TcpPacket.class);
        if (tcpPacket == null) return null;

        String srcIp = ipPacket.getHeader().getSrcAddr().getHostAddress();
        String dstIp = ipPacket.getHeader().getDstAddr().getHostAddress();
        int srcPort = tcpPacket.getHeader().getSrcPort().valueAsInt();
        int dstPort = tcpPacket.getHeader().getDstPort().valueAsInt();
        int ttl = ipPacket.getHeader().getTtl();
        int payloadSize = 0;
        if (tcpPacket.getPayload() != null) {
            payloadSize = tcpPacket.getPayload().length();
        }

        String flags = buildTcpFlags(tcpPacket.getHeader());
        Instant timestamp = Instant.now();

        log.info("TCP packet captured: {}:{} -> {}:{} flags={}",
                 srcIp, srcPort, dstIp, dstPort, flags);

        return new CapturedPacket(srcIp, dstIp, srcPort, dstPort, flags, payloadSize, ttl, timestamp, 6);
    }

    private String buildTcpFlags(TcpPacket.TcpHeader header) {
        StringBuilder sb = new StringBuilder();
        if (header.getSyn()) sb.append("SYN ");
        if (header.getAck()) sb.append("ACK ");
        if (header.getFin()) sb.append("FIN ");
        if (header.getRst()) sb.append("RST ");
        if (header.getPsh()) sb.append("PSH ");
        if (header.getUrg()) sb.append("URG ");
        return sb.toString().trim();
    }

    public BlockingQueue<CapturedPacket> getPacketQueue() {
        return packetQueue;
    }

    public boolean isRunning() {
        return running;
    }

    public long getTotalPacketsSeen() {
        return totalPacketsSeen.get();
    }

    public long getTcpPacketsParsed() {
        return tcpPacketsParsed.get();
    }

    public long getLastPacketTimeMillis() {
        return lastPacketTime.get();
    }
}
