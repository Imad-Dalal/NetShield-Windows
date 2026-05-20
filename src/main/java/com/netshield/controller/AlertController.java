package com.netshield.controller;

import com.netshield.export.LogExporter;
import com.netshield.entity.AlertEntity;
import com.netshield.repository.AlertRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/alerts")
@CrossOrigin(origins = "${netshield.cors.origins:http://localhost:3000}")
public class AlertController {

    private final AlertRepository alertRepository;
    private final LogExporter logExporter;

    public AlertController(AlertRepository alertRepository, LogExporter logExporter) {
        this.alertRepository = alertRepository;
        this.logExporter = logExporter;
    }

    @GetMapping
    public Page<AlertEntity> getAllAlerts(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        return alertRepository.findAll(PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "timestamp")));
    }

    @GetMapping("/unresolved")
    public List<AlertEntity> getUnresolvedAlerts() {
        return alertRepository.findAllUnresolved();
    }

    @GetMapping("/severity/{severity}")
    public Page<AlertEntity> getBySeverity(
            @PathVariable String severity,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        return alertRepository.findBySeverity(severity, PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "timestamp")));
    }

    @GetMapping("/stats")
    public Map<String, Object> getStats() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("totalAlerts", alertRepository.count());
        stats.put("unresolvedAlerts", alertRepository.countUnresolved());
        stats.put("alertsBySeverity", alertRepository.countBySeverity());
        stats.put("topSourceIps", alertRepository.topAlertSourceIps());
        return stats;
    }

    @PostMapping("/{id}/resolve")
    public ResponseEntity<?> resolveAlert(@PathVariable Long id) {
        return alertRepository.findById(id).map(alert -> {
            alert.setResolved(true);
            alert.setResolvedAt(Instant.now());
            alertRepository.save(alert);
            return ResponseEntity.ok().build();
        }).orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/export/json")
    public ResponseEntity<String> exportJson() {
        List<AlertEntity> alerts = alertRepository.findAll();
        String json = logExporter.exportToJson(alerts);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=alerts.json")
                .contentType(MediaType.APPLICATION_JSON)
                .body(json);
    }

    @GetMapping("/export/csv")
    public ResponseEntity<String> exportCsv() {
        List<AlertEntity> alerts = alertRepository.findAll();
        String csv = logExporter.exportToCsv(alerts);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=alerts.csv")
                .contentType(MediaType.parseMediaType("text/csv"))
                .body(csv);
    }
}
