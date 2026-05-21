package com.netshield.detection;

import com.netshield.model.AlertEvent;
import com.netshield.model.CapturedPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Component
public class PingDetectionRule {

    private static final Logger log = LoggerFactory.getLogger(PingDetectionRule.class);

    @Value("${netshield.rules.ping.enabled:true}")
    private boolean enabled;

    public Optional<AlertEvent> analyze(List<CapturedPacket> packets) {
        if (!enabled || packets == null || packets.isEmpty()) {
            return Optional.empty();
        }

        Optional<CapturedPacket> icmpPacket = packets.stream()
            .filter(CapturedPacket::isIcmp)
            .findFirst();

        if (icmpPacket.isPresent()) {
            CapturedPacket p = icmpPacket.get();

            String typeLabel = p.getIcmpType() == 8 ? "Echo Request (ping)"
                             : p.getIcmpType() == 0 ? "Echo Reply"
                             : "ICMP type=" + p.getIcmpType();

            String description = String.format(
                "ICMP packet detected from %s to %s — %s. " +
                "Any ICMP traffic is flagged as suspicious.",
                p.getSrcIp(), p.getDstIp(), typeLabel
            );

            log.warn("PING ALERT: {} -> {} ({})", p.getSrcIp(), p.getDstIp(), typeLabel);

            AlertEvent alert = new AlertEvent();
            alert.setAlertType("PING_DETECTED");
            alert.setSeverity("MEDIUM");
            alert.setSrcIp(p.getSrcIp());
            alert.setDstIp(p.getDstIp());
            alert.setDescription(description);
            alert.setPacketCount(1);
            alert.setDetectedAt(LocalDateTime.now());

            return Optional.of(alert);
        }

        return Optional.empty();
    }

    public boolean isEnabled() {
        return enabled;
    }
}
