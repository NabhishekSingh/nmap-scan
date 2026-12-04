package com.nabhishek.portscan.api.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.nabhishek.portscan.domain.Scan;
import com.nabhishek.portscan.domain.ScanStatus;
import com.nabhishek.portscan.domain.ScanType;

import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/** One row of a host's history: everything about the scan except its ports. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ScanSummaryDto(UUID scanId, String target, ScanStatus status, ScanType scanType, String portRange,
                             String resolvedIp, Instant requestedAt, Instant startedAt, Instant completedAt,
                             Long durationMs, String nmapVersion) {

    public static ScanSummaryDto from(Scan scan) {
        return new ScanSummaryDto(scan.id(), scan.target().value(), scan.status(), scan.scanType(),
                scan.portRange().asSpec(), ip(scan.resolvedIp()), scan.requestedAt(), scan.startedAt(),
                scan.completedAt(), durationMs(scan), scan.nmapVersion());
    }

    static String ip(InetAddress address) {
        return address == null ? null : address.getHostAddress();
    }

    static Long durationMs(Scan scan) {
        return scan.startedAt() == null || scan.completedAt() == null
                ? null
                : Duration.between(scan.startedAt(), scan.completedAt()).toMillis();
    }
}
