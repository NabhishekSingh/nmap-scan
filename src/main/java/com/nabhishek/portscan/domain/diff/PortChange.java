package com.nabhishek.portscan.domain.diff;

import com.nabhishek.portscan.domain.PortState;
import com.nabhishek.portscan.domain.Protocol;

public record PortChange(int port, Protocol protocol, ChangeType changeType,
                         PortState previousState, PortState currentState,
                         String previousService, String currentService,
                         String previousVersion, String currentVersion) {
}
