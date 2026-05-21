package com.netshield;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║         SQL SERVER FEATURES — FILE OWNERSHIP MAP         ║
 * ╠══════════════════════════════════════════════════════════╣
 * ║ Feature            │ Java File                           ║
 * ╠══════════════════════════════════════════════════════════╣
 * ║ JOIN (T-SQL)       │ AlertRepository.java                ║
 * ║                    │ findAlertsFromBlacklistedIPs()       ║
 * ║                    │ findUnresolvedAlertsWithBlacklist()  ║
 * ╠══════════════════════════════════════════════════════════╣
 * ║ Subqueries         │ AlertRepository.java                ║
 * ║                    │ findHighSeverityUnblockedIPs()       ║
 * ║                    │ findAlertsAboveAveragePacketCount()  ║
 * ║                    │ findLatestAlertPerIP()               ║
 * ╠══════════════════════════════════════════════════════════╣
 * ║ Functions (T-SQL)  │ ThreatIntelService.java             ║
 * ║                    │ fn_IsIPBlacklisted()                 ║
 * ║                    │ fn_GetAlertCountByIP()               ║
 * ║                    │ fn_GetThreatScore()                  ║
 * ╠══════════════════════════════════════════════════════════╣
 * ║ Triggers           │ AlertManager.java (INSERT fires     ║
 * ║                    │ trg_AfterAlertInsert automatically) ║
 * ║                    │ Defined in schema.sql               ║
 * ╠══════════════════════════════════════════════════════════╣
 * ║ Stored Procedures  │ StoredProcedureService.java         ║
 * ║                    │ sp_GetAlertSummary                  ║
 * ╚══════════════════════════════════════════════════════════╝
 */

@SpringBootApplication
@EnableScheduling
public class NetShieldApplication {

    public static void main(String[] args) {
        SpringApplication.run(NetShieldApplication.class, args);
    }
}
