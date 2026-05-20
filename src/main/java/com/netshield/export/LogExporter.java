package com.netshield.export;

import com.netshield.entity.AlertEntity;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.springframework.stereotype.Component;

import java.io.StringWriter;
import java.util.List;

@Component
public class LogExporter {

    private final ObjectMapper objectMapper;

    public LogExporter() {
        this.objectMapper = new ObjectMapper();
        this.objectMapper.registerModule(new JavaTimeModule());
        this.objectMapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        this.objectMapper.enable(SerializationFeature.INDENT_OUTPUT);
    }

    public String exportToJson(List<AlertEntity> alerts) {
        try {
            return objectMapper.writeValueAsString(alerts);
        } catch (Exception e) {
            throw new RuntimeException("Failed to export alerts to JSON", e);
        }
    }

    public String exportToCsv(List<AlertEntity> alerts) {
        StringWriter writer = new StringWriter();
        String[] headers = {"ID", "Source IP", "Alert Type", "Severity", "Description",
                "Ports Scanned", "Timestamp", "Resolved", "Resolved At"};

        try (CSVPrinter csvPrinter = new CSVPrinter(writer, CSVFormat.DEFAULT.builder()
                .setHeader(headers)
                .build())) {

            for (AlertEntity alert : alerts) {
                csvPrinter.printRecord(
                        alert.getId(),
                        alert.getSourceIp(),
                        alert.getAlertType(),
                        alert.getSeverity(),
                        alert.getDescription(),
                        alert.getPortsScanned(),
                        alert.getTimestamp().toString(),
                        alert.isResolved(),
                        alert.getResolvedAt() != null ? alert.getResolvedAt().toString() : ""
                );
            }

            return writer.toString();
        } catch (Exception e) {
            throw new RuntimeException("Failed to export alerts to CSV", e);
        }
    }
}
