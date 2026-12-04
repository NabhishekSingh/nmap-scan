package com.nabhishek.portscan.config;

import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.ScanType;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Every knob a reviewer is likely to ask to turn, bound from application.yml and overridable by
 * environment variable (scan.worker-pool-size -> SCAN_WORKERPOOLSIZE). Fails fast on nonsense.
 */
@ConfigurationProperties(prefix = "scan")
public record ScanProperties(
        int workerPoolSize,
        int queueCapacity,
        String defaultPortRange,
        ScanType defaultScanType,
        Duration scanTimeout,
        Duration resolveTimeout,
        int maxTargetsPerRequest,
        int historyPageSizeMax) {

    public ScanProperties {
        require(workerPoolSize >= 1, "scan.worker-pool-size must be >= 1");
        require(queueCapacity >= 1, "scan.queue-capacity must be >= 1");
        PortRange.parse(defaultPortRange); // throws on a bad default
        require(defaultScanType != null, "scan.default-scan-type is required");
        require(scanTimeout != null && !scanTimeout.isNegative() && !scanTimeout.isZero(), "scan.scan-timeout must be > 0");
        require(resolveTimeout != null && !resolveTimeout.isNegative() && !resolveTimeout.isZero(), "scan.resolve-timeout must be > 0");
        require(maxTargetsPerRequest >= 1, "scan.max-targets-per-request must be >= 1");
        require(historyPageSizeMax >= 1, "scan.history-page-size-max must be >= 1");
    }

    public PortRange defaultRange() {
        return PortRange.parse(defaultPortRange);
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }
}
