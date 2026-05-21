package com.netshield.service;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * SQL SERVER FEATURE: Functions (T-SQL Scalar Functions)
 * This file OWNS the Functions feature.
 * Calls all three T-SQL scalar functions using EntityManager native queries:
 *   - dbo.fn_IsIPBlacklisted(@ip)
 *   - dbo.fn_GetAlertCountByIP(@ip)
 *   - dbo.fn_GetThreatScore(@ip)
 */
@Service
public class ThreatIntelService {

    private static final Logger log = LoggerFactory.getLogger(ThreatIntelService.class);

    @PersistenceContext
    private EntityManager entityManager;

    /**
     * Calls dbo.fn_IsIPBlacklisted SQL Server scalar function.
     * Returns 1 if the IP is currently blacklisted, 0 otherwise.
     */
    public boolean isIPBlacklisted(String ip) {
        try {
            Integer result = (Integer) entityManager
                .createNativeQuery("SELECT dbo.fn_IsIPBlacklisted(:ip)")
                .setParameter("ip", ip)
                .getSingleResult();
            return result != null && result == 1;
        } catch (Exception e) {
            log.error("fn_IsIPBlacklisted error: {}", e.getMessage());
            return false;
        }
    }

    /**
     * Calls dbo.fn_GetAlertCountByIP SQL Server scalar function.
     * Returns the total number of alerts associated with the given IP.
     */
    public int getAlertCountByIP(String ip) {
        try {
            Integer result = (Integer) entityManager
                .createNativeQuery("SELECT dbo.fn_GetAlertCountByIP(:ip)")
                .setParameter("ip", ip)
                .getSingleResult();
            return result != null ? result : 0;
        } catch (Exception e) {
            log.error("fn_GetAlertCountByIP error: {}", e.getMessage());
            return 0;
        }
    }

    /**
     * Calls dbo.fn_GetThreatScore SQL Server scalar function.
     * Returns a weighted threat score (0-100) based on alert severity history.
     */
    public int getThreatScore(String ip) {
        try {
            Integer result = (Integer) entityManager
                .createNativeQuery("SELECT dbo.fn_GetThreatScore(:ip)")
                .setParameter("ip", ip)
                .getSingleResult();
            return result != null ? result : 0;
        } catch (Exception e) {
            log.error("fn_GetThreatScore error: {}", e.getMessage());
            return 0;
        }
    }

    /**
     * Returns a full threat profile for an IP by calling all 3 T-SQL scalar functions.
     */
    public Map<String, Object> getThreatProfile(String ip) {
        Map<String, Object> profile = new LinkedHashMap<>();
        profile.put("ip", ip);
        profile.put("isBlacklisted", isIPBlacklisted(ip));
        profile.put("alertCount", getAlertCountByIP(ip));
        int score = getThreatScore(ip);
        profile.put("threatScore", score);
        profile.put("riskLevel", resolveRiskLevel(score));
        return profile;
    }

    private String resolveRiskLevel(int score) {
        if (score >= 70) return "CRITICAL";
        if (score >= 40) return "HIGH";
        if (score >= 15) return "MEDIUM";
        return "LOW";
    }
}
