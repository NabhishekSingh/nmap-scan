package com.nabhishek.portscan.api.dto;

import com.nabhishek.portscan.domain.ScanType;

import java.util.List;

/** {@code portRange} and {@code scanType} are optional; configured defaults apply when absent. */
public record CreateScanRequest(List<String> targets, String portRange, ScanType scanType) {
}
