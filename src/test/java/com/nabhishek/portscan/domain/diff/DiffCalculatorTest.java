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

import static com.nabhishek.portscan.domain.PortState.CLOSED;
import static com.nabhishek.portscan.domain.PortState.FILTERED;
import static com.nabhishek.portscan.domain.PortState.OPEN;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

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

    @Test
    void noPreviousScanIsInsufficientHistoryNotAnError() {
        ScanSnapshot only = snapshot("1-1024", open(22));

        ScanDiff diff = calculator.insufficientHistory(only);

        assertThat(diff.insufficientHistory()).isTrue();
        assertThat(diff.current()).isEqualTo(only);
        assertThat(diff.previous()).isNull();
        assertThat(diff.changes()).isEmpty();
    }

    @Test
    void noScansAtAllIsAlsoInsufficientHistory() {
        assertThat(calculator.insufficientHistory(null).insufficientHistory()).isTrue();
    }

    @Test
    void identicalScansHaveNoChanges() {
        ScanDiff diff = calculator.compare(snapshot("1-1024", open(22), closed(23)), snapshot("1-1024", open(22), closed(23)));

        assertThat(diff.changes()).isEmpty();
        assertThat(diff.insufficientHistory()).isFalse();
        assertThat(diff.comparedRange()).isEqualTo(PortRange.parse("1-1024"));
    }

    @Test
    void filteredToOpenIsNewlyOpen() {
        PortChange change = onlyChange(port(80, FILTERED, "http"), port(80, OPEN, "http"));

        assertThat(change.changeType()).isEqualTo(ChangeType.NEWLY_OPEN);
        assertThat(change.previousState()).isEqualTo(FILTERED);
        assertThat(change.currentState()).isEqualTo(OPEN);
    }

    @Test
    void openToClosedIsNewlyClosed() {
        assertThat(onlyChange(open(22), closed(22)).changeType()).isEqualTo(ChangeType.NEWLY_CLOSED);
    }

    /** It stopped being accessible, which is what matters, even though the cause is a firewall. */
    @Test
    void openToFilteredIsNewlyClosed() {
        assertThat(onlyChange(open(22), port(22, FILTERED, null)).changeType()).isEqualTo(ChangeType.NEWLY_CLOSED);
    }

    @Test
    void closedToFilteredIsStateChanged() {
        assertThat(onlyChange(closed(23), port(23, FILTERED, null)).changeType()).isEqualTo(ChangeType.STATE_CHANGED);
    }

    @Test
    void sameStateDifferentServiceIsServiceChanged() {
        PortChange change = onlyChange(port(443, OPEN, "https"), port(443, OPEN, "http"));

        assertThat(change.changeType()).isEqualTo(ChangeType.SERVICE_CHANGED);
        assertThat(change.previousService()).isEqualTo("https");
        assertThat(change.currentService()).isEqualTo("http");
    }

    @Test
    void sameStateAndServiceDifferentVersionIsVersionChanged() {
        PortChange change = onlyChange(
                new PortResult(22, Protocol.TCP, OPEN, "ssh", "OpenSSH 8.2"),
                new PortResult(22, Protocol.TCP, OPEN, "ssh", "OpenSSH 9.6"));

        assertThat(change.changeType()).isEqualTo(ChangeType.VERSION_CHANGED);
        assertThat(change.previousVersion()).isEqualTo("OpenSSH 8.2");
        assertThat(change.currentVersion()).isEqualTo("OpenSSH 9.6");
    }

    /** Same rule as missing ports: a service nmap didn't name is unknown, not changed. */
    @Test
    void serviceOrVersionUnknownOnOneSideIsNotAChange() {
        ScanDiff diff = calculator.compare(
                snapshot("1-1024", port(25, CLOSED, "smtp"), new PortResult(22, Protocol.TCP, OPEN, "ssh", "OpenSSH 9.6")),
                snapshot("1-1024", closed(25), new PortResult(22, Protocol.TCP, OPEN, "ssh", null)));

        assertThat(diff.changes()).isEmpty();
    }

    @Test
    void portReportedByOnlyOneScanIsUnknownNotChanged() {
        ScanDiff diff = calculator.compare(snapshot("1-1024", open(22), open(80)), snapshot("1-1024", open(22)));

        assertThat(diff.changes()).isEmpty();
    }

    @Test
    void partiallyOverlappingRangesCompareOnlyTheOverlap() {
        ScanDiff diff = calculator.compare(
                snapshot("1-500", open(22), open(450)),
                snapshot("400-1000", closed(22), closed(450), open(900)));

        assertThat(diff.comparedRange()).isEqualTo(PortRange.parse("400-500"));
        assertThat(diff.changes()).extracting(PortChange::port).containsExactly(450);
    }

    @Test
    void disjointRangesHaveNoComparedRangeAndNoChanges() {
        ScanDiff diff = calculator.compare(snapshot("1-100", open(22)), snapshot("101-200", open(150)));

        assertThat(diff.comparedRange()).isNull();
        assertThat(diff.changes()).isEmpty();
        assertThat(diff.insufficientHistory()).isFalse();
    }

    @Test
    void differentResolvedIpIsFlagged() {
        ScanSnapshot before = snapshot("1-1024", open(22));
        ScanSnapshot after = new ScanSnapshot(UUID.randomUUID(), Instant.parse("2026-12-02T10:00:00Z"),
                ip("45.33.32.157"), PortRange.parse("1-1024"), List.of(open(22)));

        assertThat(calculator.compare(before, after).resolvedIpChanged()).isTrue();
        assertThat(calculator.compare(before, before).resolvedIpChanged()).isFalse();
    }

    @Test
    void missingResolvedIpOnOneSideIsNotAnIpChange() {
        ScanSnapshot noIp = new ScanSnapshot(UUID.randomUUID(), Instant.parse("2026-12-02T10:00:00Z"),
                null, PortRange.parse("1-1024"), List.of(open(22)));

        assertThat(calculator.compare(snapshot("1-1024", open(22)), noIp).resolvedIpChanged()).isFalse();
    }

    @Test
    void tcpAndUdpOnTheSamePortNumberAreDifferentPorts() {
        PortResult udp53Before = new PortResult(53, Protocol.UDP, PortState.OPEN_FILTERED, "domain", null);
        PortResult udp53After = new PortResult(53, Protocol.UDP, OPEN, "domain", null);

        ScanDiff diff = calculator.compare(snapshot("1-1024", closed(53), udp53Before), snapshot("1-1024", closed(53), udp53After));

        assertThat(diff.changes()).singleElement().satisfies(c -> {
            assertThat(c.protocol()).isEqualTo(Protocol.UDP);
            assertThat(c.changeType()).isEqualTo(ChangeType.NEWLY_OPEN);
        });
    }

    @Test
    void changesAreOrderedByPortThenProtocolRegardlessOfInputOrder() {
        ScanSnapshot before = snapshot("1-1024", open(443), open(22), new PortResult(53, Protocol.UDP, OPEN, null, null), open(53));
        ScanSnapshot after = snapshot("1-1024", closed(53), closed(22), new PortResult(53, Protocol.UDP, CLOSED, null, null), closed(443));

        assertThat(calculator.compare(before, after).changes())
                .extracting(PortChange::port, PortChange::protocol)
                .containsExactly(
                        tuple(22, Protocol.TCP),
                        tuple(53, Protocol.TCP),
                        tuple(53, Protocol.UDP),
                        tuple(443, Protocol.TCP));
    }

    // ---- helpers ------------------------------------------------------------------------------

    private PortChange onlyChange(PortResult before, PortResult after) {
        ScanDiff diff = calculator.compare(snapshot("1-1024", before), snapshot("1-1024", after));
        assertThat(diff.changes()).hasSize(1);
        return diff.changes().getFirst();
    }

    private static ScanSnapshot snapshot(String range, PortResult... ports) {
        return new ScanSnapshot(UUID.randomUUID(), Instant.parse("2026-12-01T10:00:00Z"),
                ip("45.33.32.156"), PortRange.parse(range), List.of(ports));
    }

    private static PortResult open(int port) {
        return new PortResult(port, Protocol.TCP, OPEN, null, null);
    }

    private static PortResult closed(int port) {
        return new PortResult(port, Protocol.TCP, CLOSED, null, null);
    }

    private static PortResult port(int port, PortState state, String service) {
        return new PortResult(port, Protocol.TCP, state, service, null);
    }

    private static InetAddress ip(String literal) {
        try {
            return InetAddress.getByName(literal); // a literal: no DNS lookup
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }
}
