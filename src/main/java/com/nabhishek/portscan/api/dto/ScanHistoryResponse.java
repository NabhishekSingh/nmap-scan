package com.nabhishek.portscan.api.dto;

import com.nabhishek.portscan.scan.ScanService.HistoryPage;

import java.util.List;

/** {@code limit} is the effective limit, so a caller asking for 500 can see it was capped. */
public record ScanHistoryResponse(String target, int limit, int offset, List<ScanSummaryDto> scans) {

    public static ScanHistoryResponse from(HistoryPage page) {
        return new ScanHistoryResponse(page.target().value(), page.limit(), page.offset(),
                page.scans().stream().map(ScanSummaryDto::from).toList());
    }
}
