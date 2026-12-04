package com.nabhishek.portscan.persistence;

import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.Scan;
import com.nabhishek.portscan.domain.ScanStatus;
import com.nabhishek.portscan.domain.ScanType;
import com.nabhishek.portscan.domain.Target;
import com.nabhishek.portscan.domain.diff.ScanSnapshot;
import com.nabhishek.portscan.persistence.entity.HostEntity;
import com.nabhishek.portscan.persistence.entity.PortResultEntity;
import com.nabhishek.portscan.persistence.entity.ScanEntity;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * The only door into the database. Takes and returns domain types; JPA entities never leave
 * this package. Each public method is one transaction.
 */
@Component
@Transactional
public class ScanStore {

    private final HostRepository hosts;
    private final ScanRepository scans;
    private final PortResultRepository portResults;
    private final EntityManager entityManager;

    public ScanStore(HostRepository hosts, ScanRepository scans, PortResultRepository portResults,
                     EntityManager entityManager) {
        this.hosts = hosts;
        this.scans = scans;
        this.portResults = portResults;
        this.entityManager = entityManager;
    }

    /** Returns the host's id, creating the row the first time this target is seen. */
    public long upsertHost(Target target) {
        hosts.insertIfAbsent(target.value(), target.type().name());
        return hosts.findByTarget(target.value()).orElseThrow().getId();
    }

    @Transactional(readOnly = true)
    public Optional<Long> findHostId(Target target) {
        return hosts.findByTarget(target.value()).map(HostEntity::getId);
    }

    @Transactional(readOnly = true)
    public Optional<Scan> findActiveScan(long hostId, ScanType type, PortRange range) {
        return scans.findActiveScan(hostId, type.name(), range.asSpec()).map(s -> s.toDomain(List.of()));
    }

    public Scan createQueuedScan(long hostId, ScanType type, PortRange range, Instant requestedAt) {
        ScanEntity scan = ScanEntity.queued(UUID.randomUUID(), hosts.getReferenceById(hostId), type, range, requestedAt);
        entityManager.persist(scan);
        return scan.toDomain(List.of());
    }

    public void markRunning(UUID scanId, Instant startedAt) {
        load(scanId).markRunning(startedAt);
    }

    public void markCompleted(UUID scanId, InetAddress resolvedIp, String nmapVersion, List<PortResult> ports,
                              Map<String, Object> rawOutput, Instant completedAt) {
        load(scanId).markCompleted(resolvedIp, nmapVersion, rawOutput, completedAt);
        // persist(), not saveAll(): these rows have assigned ids, so save() would merge() and run
        // a SELECT per row first. Inserts are batched (hibernate.jdbc.batch_size).
        ports.forEach(port -> entityManager.persist(PortResultEntity.of(scanId, port)));
    }

    public void markFailed(UUID scanId, ScanStatus status, String failureReason, InetAddress resolvedIp, Instant at) {
        load(scanId).markFailed(status, failureReason, resolvedIp, at);
    }

    @Transactional(readOnly = true)
    public Optional<Scan> findScan(UUID scanId) {
        return scans.findById(scanId).map(scan -> scan.toDomain(portsOf(scanId)));
    }

    /** History rows, newest first, without their ports (fetch a scan by id for those). */
    @Transactional(readOnly = true)
    public List<Scan> findRecentCompleted(long hostId, int limit, int offset) {
        return scans.findRecentCompleted(hostId, limit, offset).stream().map(s -> s.toDomain(List.of())).toList();
    }

    /** Newest first: element 0 is the current scan, element 1 (if any) the previous one. */
    @Transactional(readOnly = true)
    public List<ScanSnapshot> findLastTwoCompleted(long hostId) {
        return scans.findLastTwoCompleted(hostId).stream().map(s -> s.toSnapshot(portsOf(s.getId()))).toList();
    }

    /** Empty unless the scan exists, belongs to this host, and completed. */
    @Transactional(readOnly = true)
    public Optional<ScanSnapshot> findCompletedSnapshot(long hostId, UUID scanId) {
        return scans.findById(scanId)
                .filter(s -> s.getHostId() == hostId && s.getStatus() == ScanStatus.COMPLETED)
                .map(s -> s.toSnapshot(portsOf(scanId)));
    }

    public int markOrphanedScansFailed(Instant cutoff) {
        return scans.markOrphanedScansFailed(cutoff);
    }

    private ScanEntity load(UUID scanId) {
        return scans.findById(scanId).orElseThrow(() -> new IllegalStateException("scan " + scanId + " vanished"));
    }

    private List<PortResult> portsOf(UUID scanId) {
        return portResults.findByScanId(scanId).stream().map(PortResultEntity::toDomain).toList();
    }
}
