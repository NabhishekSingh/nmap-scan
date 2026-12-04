package com.nabhishek.portscan.api.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.nabhishek.portscan.domain.PortState;
import com.nabhishek.portscan.domain.Protocol;
import com.nabhishek.portscan.domain.diff.ChangeType;
import com.nabhishek.portscan.domain.diff.PortChange;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record PortChangeDto(int port, Protocol protocol, ChangeType changeType,
                            PortState previousState, PortState currentState,
                            String previousService, String currentService,
                            String previousVersion, String currentVersion) {

    public static PortChangeDto from(PortChange c) {
        return new PortChangeDto(c.port(), c.protocol(), c.changeType(), c.previousState(), c.currentState(),
                c.previousService(), c.currentService(), c.previousVersion(), c.currentVersion());
    }
}
