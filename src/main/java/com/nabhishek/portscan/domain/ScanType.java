package com.nabhishek.portscan.domain;

public enum ScanType {
    /** nmap -sT: full TCP handshake via connect(). Needs no privileges; the default. */
    TCP_CONNECT,
    /** nmap -sS: half-open SYN scan. Faster and quieter, but needs raw sockets (root + CAP_NET_RAW). */
    TCP_SYN,
    /** nmap -sU: UDP. Also needs raw sockets, and is slow by nature. */
    UDP;

    public Protocol protocol() {
        return this == UDP ? Protocol.UDP : Protocol.TCP;
    }
}
