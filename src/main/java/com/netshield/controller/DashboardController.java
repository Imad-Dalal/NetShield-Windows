package com.netshield.controller;

import com.netshield.entity.AlertEntity;
import com.netshield.model.AlertEvent;
import com.netshield.repository.AlertRepository;
import com.netshield.repository.BlacklistRepository;
import com.netshield.repository.PacketRepository;
import com.netshield.service.AlertManager;
import com.netshield.service.AlertSimulatorService;
import com.netshield.service.StoredProcedureService;
import com.netshield.service.ThreatIntelService;
import com.netshield.sniffer.PacketSniffer;
import com.netshield.service.AnalysisEngine;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api")
public class DashboardController {

    private final AlertRepository alertRepository;
    private final PacketRepository packetRepository;
    private final BlacklistRepository blacklistRepository;
    private final PacketSniffer packetSniffer;
    private final AnalysisEngine analysisEngine;
    private final AlertManager alertManager;
    private final AlertSimulatorService alertSimulatorService;
    private final ThreatIntelService threatIntelService;
    private final StoredProcedureService storedProcedureService;

    public DashboardController(AlertRepository alertRepository, PacketRepository packetRepository,
                               BlacklistRepository blacklistRepository, PacketSniffer packetSniffer,
                               AnalysisEngine analysisEngine, AlertManager alertManager,
                               AlertSimulatorService alertSimulatorService,
                               ThreatIntelService threatIntelService,
                               StoredProcedureService storedProcedureService) {
        this.alertRepository = alertRepository;
        this.packetRepository = packetRepository;
        this.blacklistRepository = blacklistRepository;
        this.packetSniffer = packetSniffer;
        this.analysisEngine = analysisEngine;
        this.alertManager = alertManager;
        this.alertSimulatorService = alertSimulatorService;
        this.threatIntelService = threatIntelService;
        this.storedProcedureService = storedProcedureService;
    }

    @GetMapping("/dashboard/overview")
    public ResponseEntity<Map<String, Object>> getOverview() {
        Map<String, Object> response = new LinkedHashMap<>();

        long totalAlerts = 0;
        long unresolved = 0;
        long blockedIps = 0;
        long packets24h = 0;

        try { totalAlerts = alertRepository.count(); } catch (Exception e) {
            System.err.println("[Overview] Error counting alerts: " + e.getMessage());
        }
        try { unresolved = alertRepository.countUnresolved(); } catch (Exception e) {
            System.err.println("[Overview] Error counting unresolved: " + e.getMessage());
        }
        try { blockedIps = blacklistRepository.countActive(); } catch (Exception e) {
            System.err.println("[Overview] Error counting blocked IPs: " + e.getMessage());
        }
        try {
            Instant now = Instant.now();
            Instant twentyFourHoursAgo = now.minusSeconds(86400);
            packets24h = packetRepository.countByDateRange(twentyFourHoursAgo, now);
        } catch (Exception e) {
            System.err.println("[Overview] Error counting packets: " + e.getMessage());
        }

        Map<String, Long> byType = new LinkedHashMap<>();
        byType.put("PORT_SCAN", 0L);
        byType.put("PING_DETECTED", 0L);
        try {
            alertRepository.countByAlertType().forEach(row ->
                byType.put((String) row[0], (Long) row[1]));
        } catch (Exception e) {
            System.err.println("[Overview] Error counting by type: " + e.getMessage());
        }

        Map<String, Long> bySeverity = new LinkedHashMap<>();
        bySeverity.put("CRITICAL", 0L);
        bySeverity.put("HIGH", 0L);
        bySeverity.put("MEDIUM", 0L);
        bySeverity.put("LOW", 0L);
        try {
            alertRepository.countBySeverity().forEach(row ->
                bySeverity.put((String) row[0], (Long) row[1]));
        } catch (Exception e) {
            System.err.println("[Overview] Error counting by severity: " + e.getMessage());
        }

        response.put("totalAlerts", totalAlerts);
        response.put("unresolvedAlerts", unresolved);
        response.put("blockedIps", blockedIps);
        response.put("packetsLast24h", packets24h);
        response.put("captureRunning", packetSniffer.isRunning());
        response.put("simulationRunning", alertSimulatorService.isRunning());
        response.put("analysisWindowSize", analysisEngine.getSlidingWindowSize());
        response.put("alertsByType", byType);
        response.put("alertsBySeverity", bySeverity);

        System.out.println("[Overview] Response: " + response);
        return ResponseEntity.ok(response);
    }

    @GetMapping("/dashboard/status")
    public ResponseEntity<Map<String, Object>> getStatus() {
        Map<String, Object> response = new LinkedHashMap<>();

        Runtime rt = Runtime.getRuntime();
        long usedMb = (rt.totalMemory() - rt.freeMemory()) / 1024 / 1024;
        long totalMb = rt.totalMemory() / 1024 / 1024;

        response.put("captureRunning", packetSniffer.isRunning());
        response.put("simulationRunning", alertSimulatorService.isRunning());
        response.put("totalPacketsCaptured", analysisEngine.getTotalPacketsCaptured());
        response.put("analysisWindowSize", analysisEngine.getSlidingWindowSize());
        response.put("queueSize", packetSniffer.getPacketQueue().size());
        response.put("memoryUsedMb", usedMb);
        response.put("memoryTotalMb", totalMb);
        response.put("uptime", LocalDateTime.now().toString());

        System.out.println("[Status] Response: " + response);
        return ResponseEntity.ok(response);
    }

    @GetMapping("/dashboard/traffic-history")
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

    @GetMapping("/dashboard/sniffer-stats")
    public ResponseEntity<Map<String, Object>> getSnifferStats() {
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("running", packetSniffer.isRunning());
        stats.put("totalPacketsSeen", packetSniffer.getTotalPacketsSeen());
        stats.put("tcpPacketsParsed", packetSniffer.getTcpPacketsParsed());
        stats.put("queueSize", packetSniffer.getPacketQueue().size());
        stats.put("queueRemaining", packetSniffer.getPacketQueue().remainingCapacity());
        return ResponseEntity.ok(stats);
    }

    @GetMapping("/system/interfaces")
    public ResponseEntity<List<Map<String, Object>>> getAvailableInterfaces() {
        return ResponseEntity.ok(packetSniffer.getAvailableInterfaces());
    }

    @GetMapping("/system/debug")
    public ResponseEntity<Map<String, Object>> getDebugInfo() {
        Map<String, Object> debug = new LinkedHashMap<>();

        long lastPacketTime = packetSniffer.getLastPacketTimeMillis();
        long lastPacketSecondsAgo = lastPacketTime > 0
                ? (System.currentTimeMillis() - lastPacketTime) / 1000
                : -1;

        debug.put("captureRunning", packetSniffer.isRunning());
        debug.put("totalPacketsCaptured", analysisEngine.getTotalPacketsCaptured());
        debug.put("queueSize", packetSniffer.getPacketQueue().size());
        debug.put("windowSize", analysisEngine.getSlidingWindowSize());
        debug.put("lastPacketSecondsAgo", lastPacketSecondsAgo);
        debug.put("availableInterfaces", packetSniffer.getAvailableInterfaces());

        Map<String, Integer> topIPs = analysisEngine.getTopIPsInWindow(5);
        List<Map<String, Object>> topIPsList = topIPs.entrySet().stream()
                .map(e -> Map.<String, Object>of("ip", e.getKey(), "distinctPorts", e.getValue()))
                .collect(Collectors.toList());
        debug.put("topIPsInWindow", topIPsList);

        return ResponseEntity.ok(debug);
    }

    // ═══════════════════════════════════════════════════════════
    // SQL SERVER FEATURE ENDPOINTS
    // Each endpoint demonstrates a specific T-SQL feature called from Java
    // ═══════════════════════════════════════════════════════════

    /**
     * Uses T-SQL FUNCTIONS via ThreatIntelService.
     * Calls fn_IsIPBlacklisted, fn_GetAlertCountByIP, fn_GetThreatScore.
     */
    @GetMapping("/threat/{ip}")
    public ResponseEntity<Map<String, Object>> getThreatProfile(@PathVariable String ip) {
        return ResponseEntity.ok(threatIntelService.getThreatProfile(ip));
    }

    /**
     * Uses T-SQL JOIN via AlertRepository.
     * INNER JOIN alerts with blacklist to find alerts from blacklisted IPs.
     */
    @GetMapping("/alerts/from-blacklisted")
    public ResponseEntity<List<AlertEntity>> getAlertsFromBlacklisted() {
        return ResponseEntity.ok(alertRepository.findAlertsFromBlacklistedIPs());
    }

    /**
     * Uses T-SQL SUBQUERY via AlertRepository.
     * NOT IN (SELECT ...) to find high-severity IPs that are NOT blacklisted.
     */
    @GetMapping("/alerts/unblocked-threats")
    public ResponseEntity<List<String>> getUnblockedThreats() {
        return ResponseEntity.ok(alertRepository.findHighSeverityUnblockedIPs());
    }

    /**
     * Uses T-SQL CORRELATED SUBQUERY via AlertRepository.
     * SELECT MAX(...) WHERE ... = outer alias to find latest alert per IP.
     */
    @GetMapping("/alerts/latest-per-ip")
    public ResponseEntity<List<AlertEntity>> getLatestPerIP() {
        return ResponseEntity.ok(alertRepository.findLatestAlertPerIP());
    }

    /**
     * Uses T-SQL STORED PROCEDURE via StoredProcedureService.
     * EXEC dbo.sp_GetAlertSummary returns alert summary counts.
     */
    @GetMapping("/alerts/summary")
    public ResponseEntity<Map<String, Object>> getAlertSummary() {
        return ResponseEntity.ok(storedProcedureService.getAlertSummary());
    }

    /**
     * Uses T-SQL SUBQUERY via AlertRepository.
     * WHERE column > (SELECT AVG(...) FROM ...) to find above-average alerts.
     */
    @GetMapping("/alerts/above-average/{type}")
    public ResponseEntity<List<AlertEntity>> getAboveAverage(@PathVariable String type) {
        return ResponseEntity.ok(alertRepository.findAlertsAboveAveragePacketCount(type));
    }

    /**
     * Uses T-SQL JOIN via AlertRepository.
     * LEFT JOIN alerts with blacklist to get full attacker profile.
     */
    @GetMapping("/alerts/with-blacklist-status")
    public ResponseEntity<List<Object[]>> getAlertsWithBlacklistStatus() {
        return ResponseEntity.ok(alertRepository.findUnresolvedAlertsWithBlacklistStatus());
    }

    @PostMapping("/simulate/alert")
    public ResponseEntity<Map<String, Object>> triggerAlert(@RequestBody Map<String, String> body) {
        AlertEvent alert = new AlertEvent();
        alert.setAlertType(body.getOrDefault("type", "PORT_SCAN"));
        alert.setSeverity(body.getOrDefault("severity", "HIGH"));
        alert.setSrcIp(body.getOrDefault("srcIp", "192.168.1.99"));
        alert.setDstIp("192.168.1.100");
        alert.setDescription("Manually triggered test alert from " + alert.getSrcIp());
        alert.setPacketCount(42);
        alert.setDetectedAt(LocalDateTime.now());

        alertManager.handleAlert(alert);

        return ResponseEntity.ok(Map.of(
            "success", true,
            "message", "Alert triggered and broadcast via WebSocket"
        ));
    }

    @PostMapping("/simulate/start")
    public ResponseEntity<Map<String, Object>> startSimulation() {
        alertSimulatorService.start();
        return ResponseEntity.ok(Map.of(
            "running", true,
            "message", "Simulation started"
        ));
    }

    @PostMapping("/simulate/stop")
    public ResponseEntity<Map<String, Object>> stopSimulation() {
        alertSimulatorService.stop();
        return ResponseEntity.ok(Map.of(
            "running", false,
            "message", "Simulation stopped"
        ));
    }

    @GetMapping("/simulate/status")
    public ResponseEntity<Map<String, Object>> simulationStatus() {
        return ResponseEntity.ok(Map.of(
            "running", alertSimulatorService.isRunning()
        ));
    }
}
