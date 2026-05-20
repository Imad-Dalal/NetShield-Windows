package com.netshield.detection;

import com.netshield.model.CapturedPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class PortScanRule {

    private static final Logger log = LoggerFactory.getLogger(PortScanRule.class);

    @Value("${netshield.detection.port-scan.threshold:20}")
    private int portScanThreshold;

    @Value("${netshield.detection.port-scan.critical-threshold:50}")
    private int criticalThreshold;

    @Value("${netshield.detection.window.seconds:5}")
    private int windowSeconds;

    private final Map<String, Set<Integer>> ipPortTracker = new ConcurrentHashMap<>();
    private final Map<String, Instant> ipFirstSeen = new ConcurrentHashMap<>();

    public Optional<ScanDetectionResult> check(List<CapturedPacket> packets) {
        Instant now = Instant.now();
        Instant windowStart = now.minusSeconds(windowSeconds);

        for (CapturedPacket pkt : packets) {
            if (pkt.getTimestamp().isBefore(windowStart)) continue;

            String srcIp = pkt.getSrcIp();
            ipPortTracker.computeIfAbsent(srcIp, k -> ConcurrentHashMap.newKeySet())
                    .add(pkt.getDstPort());
            ipFirstSeen.putIfAbsent(srcIp, pkt.getTimestamp());
        }

        for (Map.Entry<String, Set<Integer>> entry : ipPortTracker.entrySet()) {
            String srcIp = entry.getKey();
            Set<Integer> ports = entry.getValue();
            int portCount = ports.size();

            if (portCount > criticalThreshold) {
                log.warn("CRITICAL port scan from {}: {} ports in {}s", srcIp, portCount, windowSeconds);
                return Optional.of(new ScanDetectionResult(
                        srcIp, portCount, "CRITICAL",
                        "Port scan detected: " + portCount + " distinct ports in " + windowSeconds + "s window"));
            } else if (portCount > portScanThreshold) {
                log.warn("HIGH port scan from {}: {} ports in {}s", srcIp, portCount, windowSeconds);
                return Optional.of(new ScanDetectionResult(
                        srcIp, portCount, "HIGH",
                        "Port scan detected: " + portCount + " distinct ports in " + windowSeconds + "s window"));
            } else if (portCount > 5) {
                log.debug("IP {} touched {} ports in {}s window (threshold: {})", srcIp, portCount, windowSeconds, portScanThreshold);
            }
        }

        cleanExpiredEntries(windowStart);
        return Optional.empty();
    }

    private void cleanExpiredEntries(Instant windowStart) {
        Iterator<Map.Entry<String, Instant>> it = ipFirstSeen.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Instant> entry = it.next();
            if (entry.getValue().isBefore(windowStart)) {
                ipPortTracker.remove(entry.getKey());
                it.remove();
            }
        }
    }

    public void reset() {
        ipPortTracker.clear();
        ipFirstSeen.clear();
    }

    public record ScanDetectionResult(String sourceIp, int portsScanned, String severity, String description) {}
}
