package com.nabhishek.portscan.persistence.entity;

import com.nabhishek.portscan.domain.Target;
import com.nabhishek.portscan.domain.TargetType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/** Read-mostly: rows are created by HostRepository.insertIfAbsent so concurrent requests can't race. */
@Entity
@Table(name = "host")
public class HostEntity {

    @Id
    private Long id;

    @Column(nullable = false, unique = true)
    private String target;

    @Enumerated(EnumType.STRING)
    @Column(name = "target_type", nullable = false)
    private TargetType targetType;

    @Column(name = "first_seen", nullable = false, insertable = false, updatable = false)
    private Instant firstSeen;

    protected HostEntity() {
    }

    public Long getId() {
        return id;
    }

    public Target toTarget() {
        return new Target(target, targetType);
    }
}
