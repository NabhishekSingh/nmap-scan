package com.nabhishek.portscan.domain;

/** The state nmap reported for one port. {@code service} and {@code version} may be null. */
public record PortResult(int port, Protocol protocol, PortState state,
                         String service, String version) {
}
