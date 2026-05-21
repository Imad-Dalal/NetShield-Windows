package com.netshield.service;

import com.netshield.detection.PortScanRule;
import com.netshield.entity.AlertEntity;
import com.netshield.entity.BlacklistEntity;
import com.netshield.model.AlertEvent;
import com.netshield.repository.AlertRepository;
import com.netshield.repository.BlacklistRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@Service
public class AlertManager {

    private static final Logger log = LoggerFactory.getLogger(AlertManager.class);

    private final AlertRepository alertRepository;
    private final BlacklistRepository blacklistRepository;
    private final SimpMessagingTemplate messagingTemplate;

    @Value("${netshield.alert.auto-block-enabled:false}")
    private boolean autoBlockEnabled;

    public AlertManager(AlertRepository alertRepository, BlacklistRepository blacklistRepository,
                        SimpMessagingTemplate messagingTemplate) {
        this.alertRepository = alertRepository;
        this.blacklistRepository = blacklistRepository;
        this.messagingTemplate = messagingTemplate;
    }

    public void handleAlert(PortScanRule.ScanDetectionResult result) {
        AlertEntity alert = new AlertEntity(
                result.sourceIp(),
                "PORT_SCAN",
                result.severity(),
                result.description(),
                result.portsScanned()
        );

        AlertEntity saved = alertRepository.save(alert);
        log.info("Alert persisted: id={}, ip={}, severity={}", saved.getId(), saved.getSourceIp(), saved.getSeverity());

        broadcastAlert(saved);

        if (autoBlockEnabled || "CRITICAL".equals(result.severity())) {
            blockIp(result.sourceIp(), result.description());
        }
    }

    public void handleAlert(AlertEvent event) {
        AlertEntity alert = new AlertEntity();

        String srcIp = event.getSrcIp();
        if (srcIp == null || srcIp.isBlank()) {
            srcIp = "unknown-" + System.currentTimeMillis() % 1000;
        }
        alert.setSourceIp(srcIp);
        alert.setAlertType(event.getAlertType());
        alert.setSeverity(event.getSeverity());
        alert.setDescription(event.getDescription());
        alert.setPortsScanned(event.getPacketCount());
        alert.setTimestamp(Instant.now());

        AlertEntity saved = alertRepository.save(alert);
        log.info("Alert persisted and broadcast: type={} src={}", saved.getAlertType(), saved.getSourceIp());

        Map<String, Object> payload = new HashMap<>();
        payload.put("id", saved.getId());
        payload.put("alertType", saved.getAlertType());
        payload.put("severity", saved.getSeverity());
        payload.put("srcIp", saved.getSourceIp());
        payload.put("dstIp", event.getDstIp() != null ? event.getDstIp() : "");
        payload.put("description", saved.getDescription());
        payload.put("packetCount", saved.getPortsScanned());
        payload.put("timestamp", saved.getTimestamp().toString());
        payload.put("resolved", saved.isResolved());

        messagingTemplate.convertAndSend("/topic/alerts", payload);
    }

    private void broadcastAlert(AlertEntity alert) {
        Map<String, Object> alertPayload = new HashMap<>();
        alertPayload.put("id", alert.getId());
        alertPayload.put("sourceIp", alert.getSourceIp());
        alertPayload.put("alertType", alert.getAlertType());
        alertPayload.put("severity", alert.getSeverity());
        alertPayload.put("description", alert.getDescription());
        alertPayload.put("portsScanned", alert.getPortsScanned());
        alertPayload.put("timestamp", alert.getTimestamp().toString());
        alertPayload.put("resolved", alert.isResolved());

        messagingTemplate.convertAndSend("/topic/alerts", alertPayload);
    }

    public void blockIp(String ipAddress, String reason) {
        if (blacklistRepository.existsByIpAddressAndActiveTrue(ipAddress)) {
            log.info("IP {} is already blocked", ipAddress);
            return;
        }

        BlacklistEntity entry = new BlacklistEntity(ipAddress, reason);
        blacklistRepository.save(entry);
        log.info("IP {} added to blacklist: {}", ipAddress, reason);

        executeNetshBlock(ipAddress);
    }

    private void executeNetshBlock(String ipAddress) {
        String ruleName = "NetShield_Block_" + ipAddress.replace(".", "_");
        String command = String.format(
                "netsh advfirewall firewall add rule name=\"%s\" dir=in action=block remoteip=%s",
                ruleName, ipAddress);

        try {
            Process process = Runtime.getRuntime().exec(new String[]{"cmd", "/c", command});
            int exitCode = process.waitFor();

            if (exitCode == 0) {
                log.info("Firewall rule created successfully for IP: {}", ipAddress);
            } else {
                BufferedReader reader = new BufferedReader(new InputStreamReader(process.getErrorStream()));
                String line;
                StringBuilder error = new StringBuilder();
                while ((line = reader.readLine()) != null) {
                    error.append(line);
                }
                log.error("Failed to create firewall rule for {}: {}", ipAddress, error);
            }
        } catch (Exception e) {
            log.error("Exception executing netsh command for {}: {}", ipAddress, e.getMessage());
        }
    }
}
