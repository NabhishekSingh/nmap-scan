package com.nabhishek.portscan.persistence.entity;

import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.PortState;
import com.nabhishek.portscan.domain.Protocol;
import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "port_result")
public class PortResultEntity {

    /** Primary key (scan_id, port, protocol): one row per port per protocol per scan. */
    @Embeddable
    public static class Key implements Serializable {
        @Column(name = "scan_id")
        private UUID scanId;
        private int port;
        @Enumerated(EnumType.STRING)
        private Protocol protocol;

        protected Key() {
        }

        Key(UUID scanId, int port, Protocol protocol) {
            this.scanId = scanId;
            this.port = port;
            this.protocol = protocol;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Key k && port == k.port && protocol == k.protocol && Objects.equals(scanId, k.scanId);
        }

        @Override
        public int hashCode() {
            return Objects.hash(scanId, port, protocol);
        }
    }

    @EmbeddedId
    private Key id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private PortState state;

    private String service;

    private String version;

    protected PortResultEntity() {
    }

    public static PortResultEntity of(UUID scanId, PortResult result) {
        PortResultEntity entity = new PortResultEntity();
        entity.id = new Key(scanId, result.port(), result.protocol());
        entity.state = result.state();
        entity.service = result.service();
        entity.version = result.version();
        return entity;
    }

    public PortResult toDomain() {
        return new PortResult(id.port, id.protocol, state, service, version);
    }
}
