package com.nabhishek.portscan.domain.diff;

import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.PortResult;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** A completed scan, reduced to what the diff needs. {@code portRange} is what was actually looked at. */
public record ScanSnapshot(UUID scanId, Instant completedAt, InetAddress resolvedIp,
                           PortRange portRange, List<PortResult> ports) {

    public ScanSnapshot {
        ports = List.copyOf(ports);
    }
}
