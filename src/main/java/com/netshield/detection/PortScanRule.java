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

    @Value("${netshield.detection.port-scan.threshold:10}")
    private int portScanThreshold;

    @Value("${netshield.detection.port-scan.critical-threshold:30}")
    private int criticalThreshold;

    @Value("${netshield.detection.window.seconds:10}")
    private int windowSeconds;

    private final Map<String, Set<Integer>> ipPortTracker = new ConcurrentHashMap<>();
    private final Map<String, Instant> ipLastUpdated = new ConcurrentHashMap<>();

    public Optional<ScanDetectionResult> check(List<CapturedPacket> packets) {
        Instant now = Instant.now();
        Instant windowStart = now.minusSeconds(windowSeconds + 2);

        int tcpCount = 0;
        for (CapturedPacket pkt : packets) {
            if (pkt.getTimestamp().isBefore(windowStart)) continue;

            String srcIp = pkt.getSrcIp();
            ipPortTracker.computeIfAbsent(srcIp, k -> ConcurrentHashMap.newKeySet())
                    .add(pkt.getDstPort());
            ipLastUpdated.put(srcIp, now);
            if (pkt.isTcp()) {
                tcpCount++;
            }
        }

        int maxPorts = 0;
        for (Map.Entry<String, Set<Integer>> entry : ipPortTracker.entrySet()) {
            String srcIp = entry.getKey();
            Set<Integer> ports = entry.getValue();
            int portCount = ports.size();
            if (portCount > maxPorts) {
                maxPorts = portCount;
            }

            if (portCount > criticalThreshold) {
                log.warn("CRITICAL port scan from {}: {} distinct ports in {}s window", srcIp, portCount, windowSeconds);
                return Optional.of(new ScanDetectionResult(
                        srcIp, portCount, "CRITICAL",
                        "Port scan detected: " + portCount + " distinct ports in " + windowSeconds + "s window"));
            } else if (portCount > portScanThreshold) {
                log.warn("HIGH port scan from {}: {} distinct ports in {}s window", srcIp, portCount, windowSeconds);
                return Optional.of(new ScanDetectionResult(
                        srcIp, portCount, "HIGH",
                        "Port scan detected: " + portCount + " distinct ports in " + windowSeconds + "s window"));
            }
        }

        log.debug("PortScanRule: packets={}, inWindow={}, tcp={}, trackingIPs={}, maxPorts={}",
                packets.size(), packets.stream().filter(p -> !p.getTimestamp().isBefore(windowStart)).count(),
                tcpCount, ipPortTracker.size(), maxPorts);

        cleanExpiredEntries(windowStart);
        return Optional.empty();
    }

    private void cleanExpiredEntries(Instant windowStart) {
        Iterator<Map.Entry<String, Instant>> it = ipLastUpdated.entrySet().iterator();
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
        ipLastUpdated.clear();
    }

    public Map<String, Integer> getTopIPsByPortCount(int limit) {
        return ipPortTracker.entrySet().stream()
                .sorted((a, b) -> Integer.compare(b.getValue().size(), a.getValue().size()))
                .limit(limit)
                .collect(java.util.LinkedHashMap::new,
                        (m, e) -> m.put(e.getKey(), e.getValue().size()),
                        LinkedHashMap::putAll);
    }

    public record ScanDetectionResult(String sourceIp, int portsScanned, String severity, String description) {}
}
