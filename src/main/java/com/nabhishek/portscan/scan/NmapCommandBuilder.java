package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.domain.ScanType;
import com.nabhishek.portscan.domain.TargetType;
import org.springframework.stereotype.Component;

import java.net.Inet6Address;
import java.util.ArrayList;
import java.util.List;

/**
 * Builds nmap's argument list. Returns a List, never a String: the list is handed straight to
 * ProcessBuilder with no shell in between, so there is nothing to inject into. Together with
 * TargetValidator, this one file answers "how do you prevent command injection?".
 */
@Component
public final class NmapCommandBuilder {

    public List<String> build(ScanCommand command) {
        List<String> argv = new ArrayList<>();
        argv.add("nmap");
        // XML on stdout: nmap's XML schema is stable across versions; its human output is not.
        argv.addAll(List.of("-oX", "-"));
        // Skip host discovery. Firewall debugging is the use case, and many hosts drop ICMP;
        // without -Pn nmap would call them "down" and not scan a single port.
        argv.add("-Pn");
        // Belt and braces: nmap gives up on its own before our process-level timeout kills it.
        argv.addAll(List.of("--host-timeout", Math.max(1, command.timeout().toSeconds()) + "s"));
        argv.addAll(List.of("-p", command.portRange().from() + "-" + command.portRange().to()));
        argv.add(scanTypeFlag(command.scanType()));
        if (isIpv6(command)) {
            argv.add("-6");
        }
        // The target is always the final element and always exactly one element.
        argv.add(scanTarget(command));
        return List.copyOf(argv);
    }

    private static String scanTypeFlag(ScanType type) {
        return switch (type) {
            case TCP_CONNECT -> "-sT";
            case TCP_SYN -> "-sS";
            case UDP -> "-sU";
        };
    }

    /**
     * Scan the address we resolved and recorded, not the hostname: otherwise nmap resolves again
     * and could scan a different machine than the one stored in scan.resolved_ip.
     */
    private static String scanTarget(ScanCommand command) {
        return command.resolvedIp() != null ? command.resolvedIp().getHostAddress() : command.target().value();
    }

    private static boolean isIpv6(ScanCommand command) {
        return command.resolvedIp() != null
                ? command.resolvedIp() instanceof Inet6Address
                : command.target().type() == TargetType.IPV6;
    }
}
