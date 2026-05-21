package com.netshield.service;

import com.netshield.entity.TrafficStatsEntity;
import com.netshield.model.AlertEvent;
import com.netshield.repository.TrafficStatsRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
public class AlertSimulatorService {

    private static final Logger log = LoggerFactory.getLogger(AlertSimulatorService.class);

    private final AlertManager alertManager;
    private final SimpMessagingTemplate messagingTemplate;
    private final TrafficStatsRepository trafficStatsRepository;

    private final AtomicBoolean running = new AtomicBoolean(false);

    private final Random random = new Random();

    private static final String[] FAKE_IPS = {
        "192.168.1.45", "10.0.0.23", "172.16.8.100",
        "192.168.0.77", "10.10.5.12", "192.168.1.200"
    };

    private static final String[][] SCENARIOS = {
        { "PORT_SCAN",    "HIGH",     "Port scan from %s: 34 distinct ports probed in 5 seconds. Source: %s (ports 21,22,23,80,443,3389...)" },
        { "PORT_SCAN",    "CRITICAL", "Aggressive port scan from %s: 87 distinct ports probed in 3 seconds. Source: %s" },
        { "PING_DETECTED","MEDIUM",   "ICMP Echo Request from %s — network reconnaissance detected. Source: %s" },
        { "PORT_SCAN",    "HIGH",     "Stealth SYN scan from %s targeting ports 22, 3389, 5900. Source: %s" },
        { "PORT_SCAN",    "MEDIUM",   "Slow port scan from %s: 22 ports over 8 seconds (evasion attempt). Source: %s" },
    };

    public AlertSimulatorService(AlertManager alertManager,
                                  SimpMessagingTemplate messagingTemplate,
                                  TrafficStatsRepository trafficStatsRepository) {
        this.alertManager = alertManager;
        this.messagingTemplate = messagingTemplate;
        this.trafficStatsRepository = trafficStatsRepository;
    }

    public void start() {
        running.set(true);
        log.info("[SIMULATION] Started — generating immediate alert");
        generateSimulatedAlert();
    }

    public void stop() {
        running.set(false);
        log.info("[SIMULATION] Stopped");
    }

    public boolean isRunning() {
        return running.get();
    }

    @Scheduled(fixedRateString = "${netshield.simulation.interval-seconds:15}000")
    public void generateSimulatedAlert() {
        if (!running.get()) return;

        String srcIp = FAKE_IPS[random.nextInt(FAKE_IPS.length)];
        String[] scene = SCENARIOS[random.nextInt(SCENARIOS.length)];
        String type = scene[0];
        String severity = scene[1];
        String desc = String.format(scene[2], srcIp, srcIp);
        int packetCount = 10 + random.nextInt(490);

        AlertEvent alert = new AlertEvent();
        alert.setAlertType(type);
        alert.setSeverity(severity);
        alert.setSrcIp(srcIp);
        alert.setDstIp("192.168.1.100");
        alert.setDescription(desc);
        alert.setPacketCount(packetCount);
        alert.setDetectedAt(LocalDateTime.now());

        log.info("[SIMULATION] Generating fake alert: type={} severity={} src={}",
                 type, severity, srcIp);

        alertManager.handleAlert(alert);
    }

    @Scheduled(fixedRate = 1000)
    public void generateSimulatedTraffic() {

        int base = 40 + random.nextInt(160);
        int tcp = (int)(base * 0.65);
        int udp = (int)(base * 0.25);
        int icmp = base - tcp - udp;
        long bytes = base * (200 + random.nextInt(800));

        Map<String, Object> stats = new HashMap<>();
        stats.put("timestamp", Instant.now().toString());
        stats.put("packetsPerSec", base);
        stats.put("bytesPerSec", bytes);
        stats.put("tcpCount", tcp);
        stats.put("udpCount", udp);
        stats.put("icmpCount", icmp);

        messagingTemplate.convertAndSend("/topic/traffic", stats);

        TrafficStatsEntity stat = new TrafficStatsEntity();
        stat.setPacketsPerSec(base);
        stat.setBytesPerSec(bytes);
        stat.setTcpCount(tcp);
        stat.setUdpCount(udp);
        stat.setIcmpCount(icmp);
        stat.setRecordedAt(Instant.now());
        trafficStatsRepository.save(stat);
    }
}
