package com.nabhishek.portscan.api;

import com.nabhishek.portscan.api.dto.DiffResponse;
import com.nabhishek.portscan.api.dto.ScanHistoryResponse;
import com.nabhishek.portscan.domain.Target;
import com.nabhishek.portscan.domain.diff.ScanDiff;
import com.nabhishek.portscan.scan.ScanService;
import com.nabhishek.portscan.validation.TargetValidator;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;
import java.util.UUID;

/**
 * Per-host reads. The path target goes through the same TargetValidator as a scan request, so
 * it is normalised the same way ("Example.COM" finds "example.com") and is safe to echo back.
 */
@RestController
@RequestMapping("/api/v1/hosts/{target}")
public class HostController {

    private final ScanService scanService;
    private final TargetValidator validator;

    public HostController(ScanService scanService, TargetValidator validator) {
        this.scanService = scanService;
        this.validator = validator;
    }

    @GetMapping("/scans")
    public ScanHistoryResponse history(@PathVariable("target") String rawTarget,
                                       @RequestParam(defaultValue = "20") int limit,
                                       @RequestParam(defaultValue = "0") int offset) {
        Target target = validator.validate(rawTarget);
        return scanService.history(target, limit, offset)
                .map(ScanHistoryResponse::from)
                .orElseThrow(() -> unknownHost(target));
    }

    /** No params: the last two completed scans. Both params: exactly those two, in that order. */
    @GetMapping("/diff")
    public DiffResponse diff(@PathVariable("target") String rawTarget,
                             @RequestParam(required = false) UUID from,
                             @RequestParam(required = false) UUID to) {
        if ((from == null) != (to == null)) {
            throw new IllegalArgumentException("pass both 'from' and 'to' scan ids, or neither");
        }
        Target target = validator.validate(rawTarget);
        Optional<ScanDiff> diff = from == null
                ? scanService.diffForTarget(target)
                : scanService.diffBetween(target, from, to);
        return diff.map(d -> DiffResponse.from(target.value(), d)).orElseThrow(() -> from == null
                ? unknownHost(target)
                : new ResponseStatusException(HttpStatus.NOT_FOUND,
                        "Scans " + from + " and " + to + " are not both completed scans of '" + target.value() + "'"));
    }

    private static ResponseStatusException unknownHost(Target target) {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "No scans have been requested for '" + target.value() + "'");
    }
}
