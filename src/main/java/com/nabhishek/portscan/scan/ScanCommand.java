package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.ScanType;
import com.nabhishek.portscan.domain.Target;

import java.net.InetAddress;
import java.time.Duration;
import java.util.Objects;

/** Everything needed to run one scan. {@code resolvedIp} is null only if resolution was skipped. */
public record ScanCommand(Target target, InetAddress resolvedIp,
                          ScanType scanType, PortRange portRange, Duration timeout) {

    public ScanCommand {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(scanType, "scanType");
        Objects.requireNonNull(portRange, "portRange");
        Objects.requireNonNull(timeout, "timeout");
    }
}
