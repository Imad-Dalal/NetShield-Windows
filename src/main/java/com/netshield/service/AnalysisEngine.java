package com.netshield.service;

import com.netshield.detection.PingDetectionRule;
import com.netshield.detection.PortScanRule;
import com.netshield.entity.PacketEntity;
import com.netshield.model.AlertEvent;
import com.netshield.model.CapturedPacket;
import com.netshield.repository.PacketRepository;
import com.netshield.sniffer.PacketSniffer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

@Service
public class AnalysisEngine {

    private static final Logger log = LoggerFactory.getLogger(AnalysisEngine.class);

    private final PacketSniffer packetSniffer;
    private final PortScanRule portScanRule;
    private final PingDetectionRule pingDetectionRule;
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
    private final Map<String, LocalDateTime> lastAlertTime = new ConcurrentHashMap<>();
    private static final int ALERT_COOLDOWN_SECONDS = 10;

    private final ExecutorService persisterExecutor = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "PacketPersister");
        t.setDaemon(true);
        return t;
    });

    private long lastTrafficPublish = 0;
    private volatile boolean captureRunning = false;

    public AnalysisEngine(PacketSniffer packetSniffer, PortScanRule portScanRule,
                          PingDetectionRule pingDetectionRule,
                          AlertManager alertManager, SimpMessagingTemplate messagingTemplate,
                          PacketRepository packetRepository) {
        this.packetSniffer = packetSniffer;
        this.portScanRule = portScanRule;
        this.pingDetectionRule = pingDetectionRule;
        this.alertManager = alertManager;
        this.messagingTemplate = messagingTemplate;
        this.packetRepository = packetRepository;
    }

    @PostConstruct
    public void init() {
        log.info("AnalysisEngine initialized with window size: {}", windowSize);
    }

    @PreDestroy
    public void shutdown() {
        persisterExecutor.shutdownNow();
    }

    @Scheduled(fixedDelay = 1000)
    public void analyze() {
        captureRunning = packetSniffer.isRunning();

        log.debug("AnalysisEngine tick — window size: {}, queue size: {}",
                slidingWindow.size(), packetSniffer.getPacketQueue().size());

        long start = System.currentTimeMillis();

        BlockingQueue<CapturedPacket> queue = packetSniffer.getPacketQueue();
        List<CapturedPacket> batch = new ArrayList<>();
        queue.drainTo(batch, 500);

        if (batch.isEmpty()) {
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }

        for (CapturedPacket p : batch) {
            processPacket(p);
        }

        while (slidingWindow.size() > windowSize) {
            slidingWindow.removeFirst();
        }

        List<CapturedPacket> recentBatch = new ArrayList<>();
        Iterator<CapturedPacket> it = slidingWindow.descendingIterator();
        while (it.hasNext() && recentBatch.size() < 1000) {
            recentBatch.add(it.next());
        }

        if (!recentBatch.isEmpty()) {
            persistPacketsAsync(new ArrayList<>(recentBatch));
        }

        Optional<PortScanRule.ScanDetectionResult> detection = portScanRule.check(recentBatch);
        detection.ifPresent(result -> {
            Instant lastAlert = alertCooldown.get(result.sourceIp());
            if (lastAlert == null || Instant.now().minusSeconds(60).isAfter(lastAlert)) {
                if (!isOnCooldown("PORT_SCAN", result.sourceIp())) {
                    log.warn("PORT SCAN DETECTED: {} from {} ({} ports, severity: {})",
                            result.description(), result.sourceIp(), result.portsScanned(), result.severity());
                    alertManager.handleAlert(result);
                    alertCooldown.put(result.sourceIp(), Instant.now());
                }
            }
        });

        Optional<AlertEvent> pingAlert = pingDetectionRule.analyze(recentBatch);
        pingAlert.ifPresent(alert -> {
            if (!isOnCooldown(alert.getAlertType(), alert.getSrcIp())) {
                log.info("Ping alert generated, sending to AlertManager");
                alertManager.handleAlert(alert);
            }
        });

        long now = System.currentTimeMillis();
        if (now - lastTrafficPublish >= 1000) {
            publishTrafficStats();
            lastTrafficPublish = now;
        }

        resetCounters();

        long elapsed = System.currentTimeMillis() - start;
        if (elapsed > 500) {
            log.warn("Analysis cycle took {}ms (drained: {}, window: {})", elapsed, batch.size(), slidingWindow.size());
        }
    }

    private boolean isOnCooldown(String alertType, String srcIp) {
        String key = alertType + ":" + srcIp;
        LocalDateTime last = lastAlertTime.get(key);
        if (last != null && last.isAfter(LocalDateTime.now().minusSeconds(ALERT_COOLDOWN_SECONDS))) {
            return true;
        }
        lastAlertTime.put(key, LocalDateTime.now());
        return false;
    }

    private void processPacket(CapturedPacket p) {
        totalPacketsCaptured.incrementAndGet();
        packetsThisSecond.incrementAndGet();
        bytesThisSecond.addAndGet(p.getPayloadSize());
        if (p.isTcp()) {
            tcpCountThisSecond.incrementAndGet();
        }
        slidingWindow.addLast(p);
    }

    private void persistPacketsAsync(List<CapturedPacket> batch) {
        persisterExecutor.submit(() -> {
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
        });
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

    @Scheduled(fixedDelay = 5000)
    public void captureWatchdog() {
        if (!captureRunning) return;

        long lastPacket = packetSniffer.getLastPacketTimeMillis();
        if (lastPacket == 0) return;

        long secondsAgo = (System.currentTimeMillis() - lastPacket) / 1000;
        if (secondsAgo > 10) {
            log.warn("Capture watchdog: no packets for {} seconds while captureRunning=true. Restarting sniffer...", secondsAgo);
            packetSniffer.restart();
        }
    }

    @Scheduled(fixedDelay = 2000)
    public void logWindowStats() {
        int wSize = slidingWindow.size();
        int tcpCount = 0;
        int icmpCount = 0;
        Map<String, Integer> ipPortCounts = new HashMap<>();
        for (CapturedPacket p : slidingWindow) {
            if (p.isTcp()) tcpCount++;
            if (p.isIcmp()) icmpCount++;
            ipPortCounts.merge(p.getSrcIp(), 1, Integer::sum);
        }

        Map<String, Integer> topIPs = portScanRule.getTopIPsByPortCount(3);

        log.info("WindowStats: size={}, tcp={}, icmp={}, topIPs={}", wSize, tcpCount, icmpCount, topIPs);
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

    public Map<String, Integer> getTopIPsInWindow(int limit) {
        return portScanRule.getTopIPsByPortCount(limit);
    }

    public boolean isCaptureRunning() {
        return captureRunning;
    }
}
