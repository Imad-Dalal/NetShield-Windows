package com.netshield.service;

import com.netshield.detection.PortScanRule;
import com.netshield.model.CapturedPacket;
import com.netshield.sniffer.PacketSniffer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

@Service
public class AnalysisEngine {

    private static final Logger log = LoggerFactory.getLogger(AnalysisEngine.class);

    private final PacketSniffer packetSniffer;
    private final PortScanRule portScanRule;
    private final AlertManager alertManager;
    private final SimpMessagingTemplate messagingTemplate;

    @Value("${netshield.detection.sliding-window.size:5000}")
    private int windowSize;

    private final Deque<CapturedPacket> slidingWindow = new ConcurrentLinkedDeque<>();
    private final AtomicLong packetsThisSecond = new AtomicLong(0);
    private final AtomicLong bytesThisSecond = new AtomicLong(0);
    private final AtomicLong tcpCountThisSecond = new AtomicLong(0);

    public AnalysisEngine(PacketSniffer packetSniffer, PortScanRule portScanRule,
                          AlertManager alertManager, SimpMessagingTemplate messagingTemplate) {
        this.packetSniffer = packetSniffer;
        this.portScanRule = portScanRule;
        this.alertManager = alertManager;
        this.messagingTemplate = messagingTemplate;
    }

    @Scheduled(fixedRate = 1000)
    public void analyze() {
        BlockingQueue<CapturedPacket> queue = packetSniffer.getPacketQueue();
        List<CapturedPacket> batch = new ArrayList<>();

        CapturedPacket pkt;
        while ((pkt = queue.poll()) != null) {
            batch.add(pkt);
            slidingWindow.addLast(pkt);
            packetsThisSecond.incrementAndGet();
            bytesThisSecond.addAndGet(pkt.getPayloadSize());
            if (pkt.isTcp()) {
                tcpCountThisSecond.incrementAndGet();
            }
        }

        while (slidingWindow.size() > windowSize) {
            slidingWindow.removeFirst();
        }

        if (!batch.isEmpty()) {
            log.debug("Processed {} packets in last second", batch.size());
        }

        Optional<PortScanRule.ScanDetectionResult> detection = portScanRule.check(new ArrayList<>(slidingWindow));
        detection.ifPresent(result -> {
            log.warn("PORT SCAN DETECTED: {} from {} ({} ports, severity: {})",
                    result.description(), result.sourceIp(), result.portsScanned(), result.severity());
            alertManager.handleAlert(result);
        });

        publishTrafficStats();
        resetCounters();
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

    public Deque<CapturedPacket> getSlidingWindow() {
        return slidingWindow;
    }
}
