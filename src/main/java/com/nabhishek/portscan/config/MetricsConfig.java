package com.nabhishek.portscan.config;

import com.nabhishek.portscan.scan.ScanWorkerPool;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.binder.MeterBinder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Gauges that read the worker pool's live state each time Prometheus scrapes. */
@Configuration
public class MetricsConfig {

    @Bean
    MeterBinder scanWorkerPoolMetrics(ScanWorkerPool pool) {
        return registry -> {
            Gauge.builder("portscan.queue.depth", pool, ScanWorkerPool::queueDepth)
                    .description("Scans waiting for a free worker").register(registry);
            Gauge.builder("portscan.workers.active", pool, ScanWorkerPool::activeWorkers)
                    .description("Workers currently running a scan").register(registry);
        };
    }
}
