package com.netshield.service;

import com.netshield.detection.PortScanRule;
import com.netshield.entity.PacketEntity;
import com.netshield.model.CapturedPacket;
import com.netshield.repository.PacketRepository;
import com.netshield.sniffer.PacketSniffer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

@Service
public class AnalysisEngine {

    private static final Logger log = LoggerFactory.getLogger(AnalysisEngine.class);

    private final PacketSniffer packetSniffer;
    private final PortScanRule portScanRule;
    private final AlertManager alertManager;
    private final SimpMessagingTemplate messagingTemplate;
    private final PacketRepository packetRepository;

    @Value("${netshield.detection.sliding-window.size:5000}")
    private int windowSize;

    private final Deque<CapturedPacket> slidingWindow = new ConcurrentLinkedDeque<>();
    private final AtomicLong packetsThisSecond = new AtomicLong(0);
    private final AtomicLong bytesThisSecond = new AtomicLong(0);
    private final AtomicLong tcpCountThisSecond = new AtomicLong(0);
    private final AtomicLong totalPacketsCaptured = new AtomicLong(0);

    private final Map<String, Instant> alertCooldown = new ConcurrentHashMap<>();

    public AnalysisEngine(PacketSniffer packetSniffer, PortScanRule portScanRule,
                          AlertManager alertManager, SimpMessagingTemplate messagingTemplate,
                          PacketRepository packetRepository) {
        this.packetSniffer = packetSniffer;
        this.portScanRule = portScanRule;
        this.alertManager = alertManager;
        this.messagingTemplate = messagingTemplate;
        this.packetRepository = packetRepository;
    }

    @Scheduled(fixedDelay = 1000)
    public void analyze() {
        long start = System.currentTimeMillis();
        BlockingQueue<CapturedPacket> queue = packetSniffer.getPacketQueue();
        List<CapturedPacket> batch = new ArrayList<>();
        int maxBatch = 2000;

        CapturedPacket pkt;
        while (batch.size() < maxBatch && (pkt = queue.poll()) != null) {
            batch.add(pkt);
            slidingWindow.addLast(pkt);
            packetsThisSecond.incrementAndGet();
            bytesThisSecond.addAndGet(pkt.getPayloadSize());
            if (pkt.isTcp()) {
                tcpCountThisSecond.incrementAndGet();
            }
            totalPacketsCaptured.incrementAndGet();
        }

        int dropped = 0;
        while (slidingWindow.size() > windowSize) {
            slidingWindow.removeFirst();
            dropped++;
        }

        if (dropped > 0) {
            log.debug("Dropped {} old packets from sliding window", dropped);
        }

        if (!batch.isEmpty()) {
            if (batch.size() >= maxBatch) {
                log.warn("High packet rate: {} packets/sec, persisting sampled batch", batch.size());
            }
            persistPacketsAsync(batch);
        }

        Optional<PortScanRule.ScanDetectionResult> detection = portScanRule.check(batch);
        detection.ifPresent(result -> {
            Instant lastAlert = alertCooldown.get(result.sourceIp());
            if (lastAlert == null || Instant.now().minusSeconds(60).isAfter(lastAlert)) {
                log.warn("PORT SCAN DETECTED: {} from {} ({} ports, severity: {})",
                        result.description(), result.sourceIp(), result.portsScanned(), result.severity());
                alertManager.handleAlert(result);
                alertCooldown.put(result.sourceIp(), Instant.now());
            }
        });

        publishTrafficStats();
        resetCounters();

        long elapsed = System.currentTimeMillis() - start;
        if (elapsed > 800) {
            log.warn("Analysis cycle took {}ms (packets: {})", elapsed, batch.size());
        }
    }

    private void persistPacketsAsync(List<CapturedPacket> batch) {
        new Thread(() -> {
            try {
                List<PacketEntity> entities = new ArrayList<>(batch.size());
                for (CapturedPacket cp : batch) {
                    entities.add(new PacketEntity(
                            cp.getSrcIp(), cp.getDstIp(),
                            cp.getSrcPort(), cp.getDstPort(),
                            cp.getTcpFlags(), cp.getPayloadSize(),
                            cp.getTtl(), cp.getProtocol(), cp.getTimestamp()
                    ));
                }
                packetRepository.saveAll(entities);
            } catch (Exception e) {
                log.error("Failed to persist {} packets: {}", batch.size(), e.getMessage());
            }
        }, "PacketPersister").start();
    }

    private void publishTrafficStats() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("packetsPerSecond", packetsThisSecond.get());
        stats.put("bytesPerSecond", bytesThisSecond.get());
        stats.put("tcpCount", tcpCountThisSecond.get());
        stats.put("windowSize", slidingWindow.size());
        stats.put("timestamp", System.currentTimeMillis());

        messagingTemplate.convertAndSend("/topic/traffic", stats);
    }

    private void resetCounters() {
        packetsThisSecond.set(0);
        bytesThisSecond.set(0);
        tcpCountThisSecond.set(0);
    }

    public long getSlidingWindowSize() {
        return slidingWindow.size();
    }

    public long getTotalPacketsCaptured() {
        return totalPacketsCaptured.get();
    }

    public Deque<CapturedPacket> getSlidingWindow() {
        return slidingWindow;
    }
}
