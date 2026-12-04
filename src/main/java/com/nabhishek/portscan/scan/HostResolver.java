package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.config.ScanProperties;
import com.nabhishek.portscan.domain.Target;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Resolves a target once per scan, before execution; the result is stored with the scan and is
 * the exact address nmap scans. An IP literal is parsed, never looked up.
 */
@Component
public class HostResolver {

    private static final ExecutorService LOOKUPS = Executors.newVirtualThreadPerTaskExecutor();

    private final Duration timeout;

    public HostResolver(ScanProperties properties) {
        this.timeout = properties.resolveTimeout();
    }

    /** Empty if the name does not resolve, or not within the timeout. Never throws. */
    public Optional<InetAddress> resolve(Target target) {
        Future<InetAddress> lookup = LOOKUPS.submit(() -> InetAddress.getByName(target.value()));
        try {
            return Optional.of(lookup.get(timeout.toMillis(), TimeUnit.MILLISECONDS));
        } catch (TimeoutException e) {
            // InetAddress has no timeout of its own and can't be interrupted: we stop waiting and
            // let the lookup finish on its (virtual) thread in the background.
            lookup.cancel(true);
            return Optional.empty();
        } catch (ExecutionException e) {
            return Optional.empty(); // UnknownHostException
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }
}
