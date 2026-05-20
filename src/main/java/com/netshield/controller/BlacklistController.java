package com.netshield.controller;

import com.netshield.entity.BlacklistEntity;
import com.netshield.repository.BlacklistRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/blacklist")
@CrossOrigin(origins = "${netshield.cors.origins:http://localhost:3000}")
public class BlacklistController {

    private final BlacklistRepository blacklistRepository;

    public BlacklistController(BlacklistRepository blacklistRepository) {
        this.blacklistRepository = blacklistRepository;
    }

    @GetMapping
    public List<BlacklistEntity> getActiveList() {
        return blacklistRepository.findActive();
    }

    @PostMapping
    public ResponseEntity<?> blockIp(@RequestBody Map<String, String> request) {
        String ipAddress = request.get("ipAddress");
        String reason = request.getOrDefault("reason", "Manual block");

        if (ipAddress == null || ipAddress.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "ipAddress is required"));
        }

        if (blacklistRepository.existsByIpAddressAndActiveTrue(ipAddress)) {
            return ResponseEntity.badRequest().body(Map.of("error", "IP is already blocked"));
        }

        BlacklistEntity entry = new BlacklistEntity(ipAddress, reason);
        blacklistRepository.save(entry);
        return ResponseEntity.ok(entry);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<?> unblockIp(@PathVariable Long id) {
        return blacklistRepository.findById(id).map(entry -> {
            entry.setActive(false);
            entry.setUnblockedAt(java.time.Instant.now());
            blacklistRepository.save(entry);
            return ResponseEntity.ok().build();
        }).orElse(ResponseEntity.notFound().build());
    }
}
