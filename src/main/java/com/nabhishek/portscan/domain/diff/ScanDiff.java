package com.nabhishek.portscan.domain.diff;

import com.nabhishek.portscan.domain.PortRange;

import java.util.List;

/**
 * The result of comparing two scans. {@code comparedRange} is null when the scans share no
 * ports at all; {@code previous} is null when {@code insufficientHistory} is true.
 */
public record ScanDiff(ScanSnapshot previous, ScanSnapshot current,
                       PortRange comparedRange, boolean resolvedIpChanged,
                       boolean insufficientHistory, List<PortChange> changes) {

    public ScanDiff {
        changes = List.copyOf(changes);
    }
}
