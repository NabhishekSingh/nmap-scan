package com.nabhishek.portscan.persistence;

import com.nabhishek.portscan.persistence.entity.ScanEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Native SQL on purpose: each status predicate repeats its partial index's WHERE clause as a
 * literal. Postgres only uses a partial index when it can prove the query implies the index
 * predicate, and it can't prove that through a bound parameter.
 */
public interface ScanRepository extends JpaRepository<ScanEntity, UUID> {

    /** Uses idx_scan_host_active. */
    @Query(value = """
            SELECT * FROM scan
            WHERE host_id = :hostId AND scan_type = :scanType AND port_range = :portRange
              AND status IN ('QUEUED', 'RUNNING')
            ORDER BY requested_at
            LIMIT 1""", nativeQuery = true)
    Optional<ScanEntity> findActiveScan(long hostId, String scanType, String portRange);

    /** Uses idx_scan_host_completed: failed and timed-out scans never appear in history or diffs. */
    @Query(value = """
            SELECT * FROM scan
            WHERE host_id = :hostId AND status = 'COMPLETED'
            ORDER BY completed_at DESC
            LIMIT :limit OFFSET :offset""", nativeQuery = true)
    List<ScanEntity> findRecentCompleted(long hostId, int limit, int offset);

    default List<ScanEntity> findLastTwoCompleted(long hostId) {
        return findRecentCompleted(hostId, 2, 0);
    }

    /**
     * Scans left QUEUED or RUNNING by a previous process can never finish: the in-memory queue and
     * the nmap child died with it. QUEUED ones matter too, or the idempotency check would hand
     * their ids out forever.
     */
    @Modifying
    @Query(value = """
            UPDATE scan SET status = 'FAILED', failure_reason = 'orphaned_by_restart', completed_at = now()
            WHERE status IN ('QUEUED', 'RUNNING') AND requested_at < :cutoff""", nativeQuery = true)
    int markOrphanedScansFailed(Instant cutoff);
}
