package com.nabhishek.portscan.api.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.PortState;
import com.nabhishek.portscan.domain.Protocol;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record PortResultDto(int port, Protocol protocol, PortState state, String service, String version) {

    public static PortResultDto from(PortResult result) {
        return new PortResultDto(result.port(), result.protocol(), result.state(), result.service(), result.version());
    }
}
