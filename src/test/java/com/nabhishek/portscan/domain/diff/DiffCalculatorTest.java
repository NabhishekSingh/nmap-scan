package com.nabhishek.portscan.domain.diff;

import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.PortState;
import com.nabhishek.portscan.domain.Protocol;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class DiffCalculatorTest {

    private final DiffCalculator calculator = new DiffCalculator();

    /**
     * The test that justifies the port_range column. The earlier scan looked at 1-1000 and saw
     * 443 open; the later one only looked at 1-100. Port 443 did not close: nobody looked at it.
     */
    @Test
    void portOutsideTheNarrowerScanIsNeverReportedAsChanged() {
        ScanSnapshot wide = snapshot("1-1000", open(22), open(443));
        ScanSnapshot narrow = snapshot("1-100", open(22));

        ScanDiff diff = calculator.compare(wide, narrow);

        assertThat(diff.comparedRange()).isEqualTo(PortRange.parse("1-100"));
        assertThat(diff.changes()).isEmpty();
    }

    private static ScanSnapshot snapshot(String range, PortResult... ports) {
        return new ScanSnapshot(UUID.randomUUID(), Instant.parse("2026-12-01T10:00:00Z"),
                ip("45.33.32.156"), PortRange.parse(range), List.of(ports));
    }

    private static PortResult open(int port) {
        return new PortResult(port, Protocol.TCP, PortState.OPEN, null, null);
    }

    private static InetAddress ip(String literal) {
        try {
            return InetAddress.getByName(literal); // a literal: no DNS lookup
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }
}
