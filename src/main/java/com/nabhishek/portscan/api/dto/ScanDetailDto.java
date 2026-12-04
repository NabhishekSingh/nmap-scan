package com.nabhishek.portscan.api.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.Scan;
import com.nabhishek.portscan.domain.ScanStatus;
import com.nabhishek.portscan.domain.ScanType;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * A scan in full. {@code openPorts} answers the user story's first question at a glance;
 * {@code ports} has every port nmap reported a state for, because CLOSED vs FILTERED is
 * itself the answer when debugging a firewall. Both appear only once the scan is COMPLETED.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ScanDetailDto(UUID scanId, String target, ScanStatus status, ScanType scanType, String portRange,
                            String resolvedIp, Instant requestedAt, Instant startedAt, Instant completedAt,
                            Long durationMs, String nmapVersion, String failureReason,
                            List<Integer> openPorts, List<PortResultDto> ports) {

    public static ScanDetailDto from(Scan scan) {
        boolean completed = scan.status() == ScanStatus.COMPLETED;
        return new ScanDetailDto(scan.id(), scan.target().value(), scan.status(), scan.scanType(),
                scan.portRange().asSpec(), ScanSummaryDto.ip(scan.resolvedIp()), scan.requestedAt(),
                scan.startedAt(), scan.completedAt(), ScanSummaryDto.durationMs(scan), scan.nmapVersion(),
                scan.failureReason(),
                completed ? scan.ports().stream().filter(p -> p.state().isAccessible()).map(PortResult::port).toList() : null,
                completed ? scan.ports().stream().map(PortResultDto::from).toList() : null);
    }
}
