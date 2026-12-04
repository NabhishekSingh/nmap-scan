package com.nabhishek.portscan.api;

import com.nabhishek.portscan.api.dto.CreateScanRequest;
import com.nabhishek.portscan.api.dto.CreateScanResponse;
import com.nabhishek.portscan.api.dto.ScanDetailDto;
import com.nabhishek.portscan.scan.ScanService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/scans")
public class ScanController {

    private final ScanService scanService;

    public ScanController(ScanService scanService) {
        this.scanService = scanService;
    }

    /** 202, not 201: the scan has been accepted and is pending, not created in its final state. */
    @PostMapping
    public ResponseEntity<CreateScanResponse> create(@RequestBody CreateScanRequest request) {
        var submitted = scanService.submit(request.targets(), request.portRange(), request.scanType());
        return ResponseEntity.accepted().body(CreateScanResponse.from(submitted));
    }

    @GetMapping("/{scanId}")
    public ScanDetailDto get(@PathVariable UUID scanId) {
        return scanService.findScan(scanId)
                .map(ScanDetailDto::from)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No scan with id " + scanId));
    }
}
