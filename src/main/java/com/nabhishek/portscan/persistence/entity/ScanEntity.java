package com.nabhishek.portscan.persistence.entity;

import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.Scan;
import com.nabhishek.portscan.domain.ScanStatus;
import com.nabhishek.portscan.domain.ScanType;
import com.nabhishek.portscan.domain.diff.ScanSnapshot;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** One scan of one host. State transitions are methods here so the store can't set fields ad hoc. */
@Entity
@Table(name = "scan")
public class ScanEntity {

    @Id
    private UUID id;

    @ManyToOne(optional = false)
    @JoinColumn(name = "host_id")
    private HostEntity host;

    /** Hibernate 6 maps InetAddress to Postgres INET natively: no converter, no cast. */
    @JdbcTypeCode(SqlTypes.INET)
    @Column(name = "resolved_ip")
    private InetAddress resolvedIp;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ScanStatus status;

    @Enumerated(EnumType.STRING)
    @Column(name = "scan_type", nullable = false)
    private ScanType scanType;

    @Column(name = "port_range", nullable = false)
    private String portRange;

    @Column(name = "requested_at", nullable = false)
    private Instant requestedAt;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "nmap_version")
    private String nmapVersion;

    @Column(name = "failure_reason")
    private String failureReason;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "raw_output")
    private Map<String, Object> rawOutput;

    protected ScanEntity() {
    }

    public static ScanEntity queued(UUID id, HostEntity host, ScanType type, PortRange range, Instant requestedAt) {
        ScanEntity scan = new ScanEntity();
        scan.id = id;
        scan.host = host;
        scan.status = ScanStatus.QUEUED;
        scan.scanType = type;
        scan.portRange = range.asSpec();
        scan.requestedAt = requestedAt;
        return scan;
    }

    public void markRunning(Instant at) {
        status = ScanStatus.RUNNING;
        startedAt = at;
    }

    public void markCompleted(InetAddress ip, String version, Map<String, Object> raw, Instant at) {
        finish(ScanStatus.COMPLETED, ip, at);
        nmapVersion = version;
        rawOutput = raw;
    }

    public void markFailed(ScanStatus failedStatus, String reason, InetAddress ip, Instant at) {
        finish(failedStatus, ip, at);
        failureReason = reason;
    }

    private void finish(ScanStatus finalStatus, InetAddress ip, Instant at) {
        status = finalStatus;
        resolvedIp = ip;
        completedAt = at;
        durationMs = startedAt == null ? null : Duration.between(startedAt, at).toMillis();
    }

    public Scan toDomain(List<PortResult> ports) {
        return new Scan(id, host.toTarget(), resolvedIp, status, scanType, PortRange.parse(portRange),
                requestedAt, startedAt, completedAt, nmapVersion, failureReason, ports);
    }

    public ScanSnapshot toSnapshot(List<PortResult> ports) {
        return new ScanSnapshot(id, completedAt, resolvedIp, PortRange.parse(portRange), ports);
    }

    public UUID getId() {
        return id;
    }

    public Long getHostId() {
        return host.getId();
    }

    public ScanStatus getStatus() {
        return status;
    }
}
