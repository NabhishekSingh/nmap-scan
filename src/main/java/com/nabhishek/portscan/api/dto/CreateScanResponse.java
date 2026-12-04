package com.nabhishek.portscan.api.dto;

import com.nabhishek.portscan.domain.ScanStatus;
import com.nabhishek.portscan.scan.ScanService.SubmittedScan;

import java.util.List;
import java.util.UUID;

public record CreateScanResponse(List<AcceptedScan> scans) {

    /** {@code deduplicated}: an identical scan was already queued or running, and this is its id. */
    public record AcceptedScan(UUID scanId, String target, ScanStatus status, boolean deduplicated) {
    }

    public static CreateScanResponse from(List<SubmittedScan> submitted) {
        return new CreateScanResponse(submitted.stream()
                .map(s -> new AcceptedScan(s.scanId(), s.target(), s.status(), s.deduplicated()))
                .toList());
    }
}
