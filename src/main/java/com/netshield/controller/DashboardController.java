package com.netshield.controller;

import com.netshield.repository.AlertRepository;
import com.netshield.repository.BlacklistRepository;
import com.netshield.repository.PacketRepository;
import com.netshield.sniffer.PacketSniffer;
import com.netshield.service.AnalysisEngine;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/dashboard")
@CrossOrigin(origins = "${netshield.cors.origins:http://localhost:3000}")
public class DashboardController {

    private final AlertRepository alertRepository;
    private final PacketRepository packetRepository;
    private final BlacklistRepository blacklistRepository;
    private final PacketSniffer packetSniffer;
    private final AnalysisEngine analysisEngine;

    public DashboardController(AlertRepository alertRepository, PacketRepository packetRepository,
                               BlacklistRepository blacklistRepository, PacketSniffer packetSniffer,
                               AnalysisEngine analysisEngine) {
        this.alertRepository = alertRepository;
        this.packetRepository = packetRepository;
        this.blacklistRepository = blacklistRepository;
        this.packetSniffer = packetSniffer;
        this.analysisEngine = analysisEngine;
    }

    @GetMapping("/overview")
    public Map<String, Object> getOverviewStats() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("totalAlerts", alertRepository.count());
        stats.put("unresolvedAlerts", alertRepository.countUnresolved());
        stats.put("activeBlacklist", blacklistRepository.countActive());
        stats.put("snifferRunning", packetSniffer.isRunning());
        stats.put("slidingWindowSize", analysisEngine.getSlidingWindowSize());

        Instant now = Instant.now();
        Instant oneHourAgo = now.minusSeconds(3600);
        stats.put("packetsLastHour", packetRepository.countByDateRange(oneHourAgo, now));
        stats.put("alertsLastHour", alertRepository.countByDateRange(oneHourAgo, now));

        return stats;
    }

    @GetMapping("/traffic-history")
    public List<Map<String, Object>> getTrafficHistory(
            @RequestParam(defaultValue = "60") int minutes) {
        Instant now = Instant.now();
        Instant start = now.minusSeconds(minutes * 60L);

        long totalPackets = packetRepository.countByDateRange(start, now);
        Long totalBytes = packetRepository.sumPayloadByDateRange(start, now);
        long tcpCount = packetRepository.countTcpByDateRange(start, now);

        return List.of(Map.of(
                "period", minutes + " minutes",
                "totalPackets", totalPackets,
                "totalBytes", totalBytes != null ? totalBytes : 0,
                "tcpPackets", tcpCount,
                "startTime", start.toString(),
                "endTime", now.toString()
        ));
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> getSystemStatus() {
        Runtime runtime = Runtime.getRuntime();
        long usedMemoryMb = (runtime.totalMemory() - runtime.freeMemory()) / (1024 * 1024);

        Map<String, Object> status = new HashMap<>();
        status.put("snifferRunning", packetSniffer.isRunning());
        status.put("databaseConnected", true);
        status.put("activeBlacklistSize", blacklistRepository.countActive());
        status.put("slidingWindowPackets", analysisEngine.getSlidingWindowSize());
        status.put("totalPacketsCaptured", analysisEngine.getTotalPacketsCaptured());
        status.put("memoryUsedMb", usedMemoryMb);
        status.put("timestamp", Instant.now().toString());
        status.put("uptime", java.lang.management.ManagementFactory.getRuntimeMXBean().getUptime());

        return ResponseEntity.ok(status);
    }
}
