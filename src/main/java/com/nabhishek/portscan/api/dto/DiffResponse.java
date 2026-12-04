package com.nabhishek.portscan.api.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.nabhishek.portscan.domain.diff.ScanDiff;
import com.nabhishek.portscan.domain.diff.ScanSnapshot;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * With fewer than two completed scans this is still a 200: insufficientHistory=true and no
 * changes. "Nothing to compare yet" is a valid answer about a host that exists, not a 404.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record DiffResponse(String target, boolean insufficientHistory, String comparedRange,
                           boolean resolvedIpChanged, ScanRef from, ScanRef to, List<PortChangeDto> changes) {

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ScanRef(UUID scanId, Instant completedAt, String resolvedIp, String portRange) {

        static ScanRef from(ScanSnapshot snapshot) {
            return snapshot == null ? null : new ScanRef(snapshot.scanId(), snapshot.completedAt(),
                    ScanSummaryDto.ip(snapshot.resolvedIp()), snapshot.portRange().asSpec());
        }
    }

    public static DiffResponse from(String target, ScanDiff diff) {
        return new DiffResponse(target, diff.insufficientHistory(),
                diff.comparedRange() == null ? null : diff.comparedRange().asSpec(),
                diff.resolvedIpChanged(), ScanRef.from(diff.previous()), ScanRef.from(diff.current()),
                diff.changes().stream().map(PortChangeDto::from).toList());
    }
}
