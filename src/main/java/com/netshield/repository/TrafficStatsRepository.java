package com.netshield.repository;

import com.netshield.entity.TrafficStatsEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface TrafficStatsRepository extends JpaRepository<TrafficStatsEntity, Long> {
}
