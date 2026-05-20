package com.netshield.detection;

import com.netshield.model.CapturedPacket;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class PortScanRule {

    @Value("${netshield.detection.port-scan.threshold:20}")
    private int portScanThreshold;

    @Value("${netshield.detection.port-scan.critical-threshold:50}")
    private int criticalThreshold;

    @Value("${netshield.detection.window.seconds:5}")
    private int windowSeconds;

    private final Map<String, List<PortAccess>> accessLog = new ConcurrentHashMap<>();

    public record PortAccess(int port, Instant timestamp) {}

    public Optional<ScanDetectionResult> check(List<CapturedPacket> packets) {
        cleanOldEntries();

        for (CapturedPacket pkt : packets) {
            String srcIp = pkt.getSrcIp();
            accessLog.computeIfAbsent(srcIp, k -> Collections.synchronizedList(new ArrayList<>()))
                    .add(new PortAccess(pkt.getDstPort(), pkt.getTimestamp()));
        }

        for (Map.Entry<String, List<PortAccess>> entry : accessLog.entrySet()) {
            String srcIp = entry.getKey();
            List<PortAccess> accesses = entry.getValue();

            Instant windowStart = Instant.now().minusSeconds(windowSeconds);
            Set<Integer> distinctPorts = new HashSet<>();

            for (PortAccess access : accesses) {
                if (access.timestamp().isAfter(windowStart)) {
                    distinctPorts.add(access.port());
                }
            }

            int portCount = distinctPorts.size();

            if (portCount > criticalThreshold) {
                return Optional.of(new ScanDetectionResult(
                        srcIp, portCount, "CRITICAL",
                        "Port scan detected: " + portCount + " distinct ports in " + windowSeconds + "s window"));
            } else if (portCount > portScanThreshold) {
                return Optional.of(new ScanDetectionResult(
                        srcIp, portCount, "HIGH",
                        "Port scan detected: " + portCount + " distinct ports in " + windowSeconds + "s window"));
            }
        }

        return Optional.empty();
    }

    private void cleanOldEntries() {
        Instant cutoff = Instant.now().minusSeconds(windowSeconds * 2);
        accessLog.entrySet().removeIf(entry -> {
            entry.getValue().removeIf(access -> access.timestamp().isBefore(cutoff));
            return entry.getValue().isEmpty();
        });
    }

    public record ScanDetectionResult(String sourceIp, int portsScanned, String severity, String description) {}
}
