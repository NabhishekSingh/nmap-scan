package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.config.ScanProperties;
import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.Scan;
import com.nabhishek.portscan.domain.ScanStatus;
import com.nabhishek.portscan.domain.ScanType;
import com.nabhishek.portscan.domain.Target;
import com.nabhishek.portscan.domain.diff.DiffCalculator;
import com.nabhishek.portscan.domain.diff.ScanDiff;
import com.nabhishek.portscan.domain.diff.ScanSnapshot;
import com.nabhishek.portscan.metrics.ScanMetrics;
import com.nabhishek.portscan.persistence.ScanStore;
import com.nabhishek.portscan.validation.TargetValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

import java.lang.management.ManagementFactory;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Use cases: submit scans, read them back, diff them. Deliberately NOT @Transactional: each
 * ScanStore call commits on its own, so a QUEUED row is committed before a worker can pick it up.
 */
@Service
public class ScanService {

    public record SubmittedScan(UUID scanId, String target, ScanStatus status, boolean deduplicated) {
    }

    public record HistoryPage(Target target, int limit, int offset, List<Scan> scans) {
    }

    private static final Logger log = LoggerFactory.getLogger(ScanService.class);

    private final TargetValidator validator;
    private final ScanStore store;
    private final ScanWorkerPool workers;
    private final ScanProperties properties;
    private final ScanMetrics metrics;
    private final DiffCalculator diffCalculator = new DiffCalculator(); // pure: nothing to inject

    public ScanService(TargetValidator validator, ScanStore store, ScanWorkerPool workers, ScanProperties properties,
                       ScanMetrics metrics) {
        this.validator = validator;
        this.store = store;
        this.workers = workers;
        this.properties = properties;
        this.metrics = metrics;
    }

    /** All-or-nothing: if any target is invalid, nothing is queued. Returns immediately. */
    public List<SubmittedScan> submit(List<String> rawTargets, String portRangeSpec, ScanType scanType) {
        // Size first: it is cheap and stops a 10,000-target request before we validate any of it.
        if (rawTargets == null || rawTargets.isEmpty()) {
            throw new IllegalArgumentException("targets must contain at least one entry");
        }
        if (rawTargets.size() > properties.maxTargetsPerRequest()) {
            throw new IllegalArgumentException("too many targets: " + rawTargets.size()
                    + " (max " + properties.maxTargetsPerRequest() + " per request)");
        }
        List<Target> targets = rawTargets.stream().map(validator::validate).toList();
        PortRange range = portRangeSpec == null ? properties.defaultRange() : PortRange.parse(portRangeSpec);
        ScanType type = scanType == null ? properties.defaultScanType() : scanType;

        List<SubmittedScan> submitted = new ArrayList<>();
        for (Target target : targets) {
            submitted.add(submitOne(target, type, range));
        }
        return submitted;
    }

    private SubmittedScan submitOne(Target target, ScanType type, PortRange range) {
        long hostId = store.upsertHost(target);
        // Idempotency: the same scan already waiting or running? Hand back its id instead.
        Optional<Scan> inFlight = store.findActiveScan(hostId, type, range);
        if (inFlight.isPresent()) {
            return new SubmittedScan(inFlight.get().id(), target.value(), inFlight.get().status(), true);
        }
        Scan queued = store.createQueuedScan(hostId, type, range, Instant.now());
        workers.submit(queued); // queue full: marks it FAILED(queue_full) and throws -> 503
        metrics.scanSubmitted();
        return new SubmittedScan(queued.id(), target.value(), ScanStatus.QUEUED, false);
    }

    public Optional<Scan> findScan(UUID scanId) {
        return store.findScan(scanId);
    }

    /** Completed scans, newest first. Empty if the target has never been submitted. */
    public Optional<HistoryPage> history(Target target, int limit, int offset) {
        if (limit < 1 || offset < 0) {
            throw new IllegalArgumentException("limit must be >= 1 and offset >= 0");
        }
        int cappedLimit = Math.min(limit, properties.historyPageSizeMax());
        return store.findHostId(target).map(hostId ->
                new HistoryPage(target, cappedLimit, offset, store.findRecentCompleted(hostId, cappedLimit, offset)));
    }

    /** The two most recent completed scans. Empty only if the target is unknown. */
    public Optional<ScanDiff> diffForTarget(Target target) {
        return store.findHostId(target).map(hostId -> {
            List<ScanSnapshot> newestFirst = store.findLastTwoCompleted(hostId);
            if (newestFirst.size() < 2) {
                return diffCalculator.insufficientHistory(newestFirst.isEmpty() ? null : newestFirst.getFirst());
            }
            return diffCalculator.compare(newestFirst.get(1), newestFirst.get(0));
        });
    }

    /** Two specific scans, in the caller's order. Empty unless both are completed scans of this target. */
    public Optional<ScanDiff> diffBetween(Target target, UUID fromScanId, UUID toScanId) {
        return store.findHostId(target).flatMap(hostId -> {
            Optional<ScanSnapshot> from = store.findCompletedSnapshot(hostId, fromScanId);
            Optional<ScanSnapshot> to = store.findCompletedSnapshot(hostId, toScanId);
            return from.isPresent() && to.isPresent()
                    ? Optional.of(diffCalculator.compare(from.get(), to.get()))
                    : Optional.empty();
        });
    }

    /**
     * Answers "what happens if the service dies mid-scan?". Anything requested before this JVM
     * started belonged to a process that is gone, along with its queue and its nmap children.
     */
    @EventListener(ApplicationReadyEvent.class)
    public void failScansOrphanedByRestart() {
        Instant processStart = Instant.ofEpochMilli(ManagementFactory.getRuntimeMXBean().getStartTime());
        int orphaned = store.markOrphanedScansFailed(processStart);
        if (orphaned > 0) {
            metrics.scansFailed(ScanMetrics.ORPHANED_BY_RESTART, orphaned);
            log.warn("Marked {} scans from a previous run as FAILED (orphaned_by_restart)", orphaned);
        }
    }
}
