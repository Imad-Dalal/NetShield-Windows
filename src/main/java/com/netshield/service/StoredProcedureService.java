package com.netshield.service;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SQL SERVER FEATURE: Stored Procedures
 * This file OWNS the Stored Procedure feature.
 * Calls dbo.sp_GetAlertSummary stored procedure via EntityManager native query.
 */
@Service
public class StoredProcedureService {

    private static final Logger log = LoggerFactory.getLogger(StoredProcedureService.class);

    @PersistenceContext
    private EntityManager entityManager;

    /**
     * Calls dbo.sp_GetAlertSummary stored procedure.
     * The procedure returns two result sets:
     *   1. Overall alert counts (total, unresolved, by severity)
     *   2. Hourly alert distribution for the last 24 hours
     * This method reads the first result set.
     */
    @SuppressWarnings("unchecked")
    public Map<String, Object> getAlertSummary() {
        Map<String, Object> summary = new LinkedHashMap<>();
        try {
            List<Object[]> rows = entityManager
                .createNativeQuery("EXEC dbo.sp_GetAlertSummary")
                .getResultList();

            if (!rows.isEmpty()) {
                Object[] row = rows.get(0);
                summary.put("totalAlerts", toLong(row[0]));
                summary.put("unresolved", toLong(row[1]));
                summary.put("criticalCount", toLong(row[2]));
                summary.put("highCount", toLong(row[3]));
                summary.put("mediumCount", toLong(row[4]));
                summary.put("lowCount", toLong(row[5]));
            }
        } catch (Exception e) {
            log.error("sp_GetAlertSummary error: {}", e.getMessage());
            summary.put("error", e.getMessage());
        }
        return summary;
    }

    private long toLong(Object val) {
        if (val == null) return 0L;
        if (val instanceof Long) return (Long) val;
        if (val instanceof Integer) return ((Integer) val).longValue();
        if (val instanceof Number) return ((Number) val).longValue();
        return 0L;
    }
}
