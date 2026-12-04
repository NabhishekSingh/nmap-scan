package com.nabhishek.portscan.metrics;

import com.nabhishek.portscan.scan.ScanExecutionException;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Scan counters and timings, exposed at /actuator/prometheus as portscan_*. The two worth paging
 * on are sustained growth of portscan_queue_depth and the rate of
 * portscan_scans_failed_total{reason="timeout"} (see DESIGN.md). Gauges live in MetricsConfig.
 */
@Component
public class ScanMetrics {

    public static final String QUEUE_FULL = "queue_full";
    public static final String ORPHANED_BY_RESTART = "orphaned_by_restart";
    public static final String INTERNAL_ERROR = "internal_error";

    private final MeterRegistry registry;
    private final Counter submitted;
    private final Counter completed;
    private final Timer duration;

    public ScanMetrics(MeterRegistry registry) {
        this.registry = registry;
        this.submitted = Counter.builder("portscan.scans.submitted")
                .description("Scans accepted and queued (a deduplicated request does not count)").register(registry);
        this.completed = Counter.builder("portscan.scans.completed")
                .description("Scans that finished with a trustworthy result").register(registry);
        this.duration = Timer.builder("portscan.scan.duration")
                .description("Time from RUNNING to COMPLETED, for completed scans")
                .publishPercentiles(0.5, 0.95, 0.99).register(registry);
        // Register every reason at zero so rate() queries and alerts work before the first failure.
        knownFailureReasons().forEach(this::failedCounter);
    }

    public void scanSubmitted() {
        submitted.increment();
    }

    public void scanCompleted(Duration took) {
        completed.increment();
        duration.record(took);
    }

    public void scanFailed(String reason) {
        scansFailed(reason, 1);
    }

    public void scansFailed(String reason, int count) {
        failedCounter(reason).increment(count);
    }

    private Counter failedCounter(String reason) {
        return Counter.builder("portscan.scans.failed")
                .description("Scans that ended FAILED or TIMED_OUT, by reason").tag("reason", reason).register(registry);
    }

    private static List<String> knownFailureReasons() {
        List<String> reasons = new ArrayList<>();
        for (ScanExecutionException.Reason reason : ScanExecutionException.Reason.values()) {
            reasons.add(reason.code());
        }
        reasons.addAll(List.of(QUEUE_FULL, ORPHANED_BY_RESTART, INTERNAL_ERROR));
        return reasons;
    }
}
