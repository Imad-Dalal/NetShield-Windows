package com.netshield.sniffer;

import com.netshield.model.CapturedPacket;
import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import org.pcap4j.util.NifSelector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;

@Component
public class PacketSniffer {

    private static final Logger log = LoggerFactory.getLogger(PacketSniffer.class);

    private final BlockingQueue<CapturedPacket> packetQueue = new LinkedBlockingQueue<>(100000);

    @Value("${netshield.network.interface:Ethernet}")
    private String networkInterface;

    @Value("${netshield.snapshot.length:65536}")
    private int snapshotLength;

    @Value("${netshield.read.timeout:10}")
    private int readTimeout;

    private PcapHandle handle;
    private Thread captureThread;
    private volatile boolean running = false;

    @PostConstruct
    public void init() {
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

        captureThread = new Thread(this::captureLoop, "PacketSniffer-Daemon");
        captureThread.setDaemon(true);
        captureThread.start();
        running = true;
        log.info("Packet sniffer started on interface: {}", networkInterface);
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
        log.info("Packet sniffer stopped");
    }

    private void captureLoop() {
        PcapNetworkInterface nif = findNetworkInterface();
        if (nif == null) {
            log.error("No suitable network interface found. Sniffer cannot start.");
            running = false;
            return;
        }

        try {
            handle = nif.openLive(snapshotLength, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, readTimeout);
        } catch (PcapNativeException e) {
            log.error("Failed to open network interface: {}", e.getMessage());
            running = false;
            return;
        }

        PacketListener listener = packet -> {
            if (!running) return;

            try {
                CapturedPacket cp = parsePacket(packet);
                if (cp != null && cp.isTcp()) {
                    packetQueue.offer(cp);
                }
            } catch (Exception e) {
                log.debug("Error parsing packet: {}", e.getMessage());
            }
        };

        try {
            handle.loop(-1, listener);
        } catch (PcapNativeException | NotOpenException | InterruptedException e) {
            if (running) {
                log.error("Capture loop error: {}", e.getMessage());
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

        log.info("Available network interfaces:");
        for (PcapNetworkInterface nif : allDevs) {
            log.info("  - {} ({})", nif.getName(), nif.getDescription());
        }

        String[] skipKeywords = {"virtualbox", "vmware", "hyper-v", "loopback", "wan miniport", "microsoft wi-fi direct"};

        for (PcapNetworkInterface nif : allDevs) {
            String desc = nif.getDescription().toLowerCase();
            boolean isVirtual = false;
            for (String keyword : skipKeywords) {
                if (desc.contains(keyword)) {
                    isVirtual = true;
                    break;
                }
            }
            if (isVirtual) continue;

            if (nif.getName().toLowerCase().contains(networkInterface.toLowerCase()) ||
                desc.contains(networkInterface.toLowerCase())) {
                log.info("Selected interface by name match: {} ({})", nif.getName(), nif.getDescription());
                return nif;
            }
        }

        for (PcapNetworkInterface nif : allDevs) {
            String desc = nif.getDescription().toLowerCase();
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
                        log.info("Selected interface by non-loopback address: {} ({})", nif.getName(), nif.getDescription());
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

    private CapturedPacket parsePacket(Packet packet) {
        if (packet == null) return null;

        IpV4Packet ipPacket = packet.get(IpV4Packet.class);
        if (ipPacket == null) return null;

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
}
