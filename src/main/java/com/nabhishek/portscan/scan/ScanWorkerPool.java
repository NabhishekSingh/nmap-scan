package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.config.ScanProperties;
import com.nabhishek.portscan.domain.Scan;
import com.nabhishek.portscan.domain.ScanStatus;
import com.nabhishek.portscan.persistence.ScanStore;
import com.nabhishek.portscan.scan.NmapXmlParser.ParsedScan;
import com.nabhishek.portscan.scan.ScanExecutionException.Reason;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * A fixed number of workers in front of a BOUNDED queue. When the queue is full we shed load:
 * the scan is marked FAILED(queue_full) and the caller gets a 503 straight away, rather than a
 * silent multi-minute wait behind an ever-growing queue. For a debugging tool that is the
 * right way round.
 */
@Component
public class ScanWorkerPool {

    public static final String QUEUE_FULL = "queue_full";
    private static final Logger log = LoggerFactory.getLogger(ScanWorkerPool.class);

    private final ThreadPoolExecutor executor;
    private final ScanStore store;
    private final HostResolver resolver;
    private final ScanExecutor scanner;
    private final NmapXmlParser parser;
    private final Duration scanTimeout;

    public ScanWorkerPool(ScanProperties properties, ScanStore store, HostResolver resolver,
                          ScanExecutor scanner, NmapXmlParser parser) {
        this.store = store;
        this.resolver = resolver;
        this.scanner = scanner;
        this.parser = parser;
        this.scanTimeout = properties.scanTimeout();
        this.executor = new ThreadPoolExecutor(
                properties.workerPoolSize(), properties.workerPoolSize(), 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(properties.queueCapacity()),
                Thread.ofPlatform().name("scan-worker-", 1).factory(),
                this::rejectWhenFull);
    }

    /** Queues the scan. Throws RejectedExecutionException (-> HTTP 503) if the queue is full. */
    public void submit(Scan queued) {
        executor.execute(new ScanJob(queued));
    }

    public int queueDepth() {
        return executor.getQueue().size();
    }

    public int activeWorkers() {
        return executor.getActiveCount();
    }

    private void rejectWhenFull(Runnable job, ThreadPoolExecutor pool) {
        UUID scanId = ((ScanJob) job).scan.id();
        store.markFailed(scanId, ScanStatus.FAILED, QUEUE_FULL, null, Instant.now());
        throw new RejectedExecutionException("scan queue is full (" + pool.getQueue().size() + " waiting)");
    }

    /** One scan, start to finish. Never throws: every outcome is written to the scan row. */
    void runScan(Scan scan) {
        InetAddress resolvedIp = null;
        try {
            store.markRunning(scan.id(), Instant.now());
            resolvedIp = resolver.resolve(scan.target())
                    .orElseThrow(() -> new ScanExecutionException(Reason.UNRESOLVABLE, null));
            ScanOutput output = scanner.execute(
                    new ScanCommand(scan.target(), resolvedIp, scan.scanType(), scan.portRange(), scanTimeout));
            ParsedScan parsed = parser.parse(output.rawXml());
            store.markCompleted(scan.id(), resolvedIp, parsed.nmapVersion(), parsed.ports(), rawOutput(output), Instant.now());
            log.info("Scan {} of {} completed: {} ports reported", scan.id(), scan.target().value(), parsed.ports().size());
        } catch (ScanExecutionException e) {
            ScanStatus status = e.reason() == Reason.TIMEOUT ? ScanStatus.TIMED_OUT : ScanStatus.FAILED;
            log.warn("Scan {} of {} {}: {}", scan.id(), scan.target().value(), status, e.failureReason());
            recordFailure(scan.id(), status, e.failureReason(), resolvedIp);
        } catch (RuntimeException e) {
            log.error("Scan {} failed unexpectedly", scan.id(), e);
            recordFailure(scan.id(), ScanStatus.FAILED, "internal_error", resolvedIp);
        }
    }

    private void recordFailure(UUID scanId, ScanStatus status, String reason, InetAddress resolvedIp) {
        try {
            store.markFailed(scanId, status, reason, resolvedIp, Instant.now());
        } catch (RuntimeException e) {
            // Nothing more we can do from here; startup reconciliation fails it on the next restart.
            log.error("Could not record failure of scan {}", scanId, e);
        }
    }

    /** The raw XML, kept so a future parser fix can be replayed against historical scans. */
    private static Map<String, Object> rawOutput(ScanOutput output) {
        return Map.of("format", "nmap-xml", "exitCode", output.exitCode(),
                "elapsedMs", output.elapsed().toMillis(), "xml", output.rawXml());
    }

    /** Interrupts running workers, which makes NmapScanExecutor kill its nmap child. */
    @PreDestroy
    void shutdown() throws InterruptedException {
        executor.shutdownNow();
        executor.awaitTermination(5, TimeUnit.SECONDS);
    }

    private final class ScanJob implements Runnable {
        private final Scan scan;

        private ScanJob(Scan scan) {
            this.scan = scan;
        }

        @Override
        public void run() {
            runScan(scan);
        }
    }
}
