package com.nabhishek.portscan.domain;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record Scan(UUID id, Target target, InetAddress resolvedIp, ScanStatus status,
                   ScanType scanType, PortRange portRange,
                   Instant requestedAt, Instant startedAt, Instant completedAt,
                   String nmapVersion, String failureReason,
                   List<PortResult> ports) {

    public Scan {
        ports = ports == null ? List.of() : List.copyOf(ports);
    }
}
