package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.PortState;
import com.nabhishek.portscan.domain.Protocol;
import com.nabhishek.portscan.scan.NmapXmlParser.ParsedScan;
import com.nabhishek.portscan.scan.ScanExecutionException.Reason;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

class NmapXmlParserTest {

    private final NmapXmlParser parser = new NmapXmlParser();

    @Test
    void normalHostReportsOpenAndFilteredPortsAndExpandsTheCollapsedClosedOnes() throws Exception {
        ParsedScan scan = parser.parse(fixture("normal-host.xml"));

        assertThat(scan.nmapVersion()).isEqualTo("7.80");
        assertThat(scan.hostUp()).isTrue();
        assertThat(scan.startedAt()).isBefore(scan.finishedAt());
        assertThat(scan.ports()).filteredOn(p -> p.state().isAccessible())
                .extracting(PortResult::port, PortResult::service).containsExactlyInAnyOrder(tuple(22, "ssh"), tuple(80, "http"));
        assertThat(scan.ports()).contains(new PortResult(25, Protocol.TCP, PortState.FILTERED, "smtp", null));
        // <extraports state="closed" count="1021"> in nmap 7.80 format: every other scanned port is CLOSED.
        assertThat(scan.ports()).hasSize(1024);
        assertThat(scan.ports()).filteredOn(p -> p.state() == PortState.CLOSED).hasSize(1021);
    }

    @Test
    void hostWithNoOpenPortsHasEveryScannedPortClosed() throws Exception {
        ParsedScan scan = parser.parse(fixture("no-open-ports.xml"));

        assertThat(scan.hostUp()).isTrue();
        assertThat(scan.ports()).hasSize(100).allMatch(p -> p.state() == PortState.CLOSED);
        assertThat(scan.ports()).noneMatch(p -> p.state().isAccessible());
    }

    /** With -Pn nmap never calls a host down: an unreachable one shows every port FILTERED. */
    @Test
    void unreachableHostIsACompletedScanWithEveryPortFilteredNotAFailure() throws Exception {
        ParsedScan scan = parser.parse(fixture("host-down.xml")); // nmap 7.9x: extrareasons lists the ports

        assertThat(scan.ports()).hasSize(100).allMatch(p -> p.state() == PortState.FILTERED);
    }

    @Test
    void hostReportedDownIsACompletedScanWithZeroPorts() throws Exception {
        String down = fixture("no-open-ports.xml")
                .replace("<status state=\"up\" reason=\"user-set\"", "<status state=\"down\" reason=\"no-response\"")
                .replaceAll("(?s)<ports>.*</ports>", "");

        ParsedScan scan = parser.parse(down);

        assertThat(scan.hostUp()).isFalse();
        assertThat(scan.ports()).isEmpty();
    }

    @Test
    void unresolvableTargetIsATypedFailure() {
        assertFailsWith(fixture("unresolvable.xml"), Reason.UNRESOLVABLE);
    }

    @Test
    void serviceProductAndVersionAreJoined() throws Exception {
        ParsedScan scan = parser.parse(fixture("with-service-versions.xml"));

        assertThat(scan.ports()).containsExactlyInAnyOrder(
                new PortResult(22, Protocol.TCP, PortState.OPEN, "ssh", "OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13"),
                new PortResult(80, Protocol.TCP, PortState.OPEN, "http", "Apache httpd 2.4.7"));
    }

    @Test
    void truncatedDocumentThrowsRatherThanReturningPartialResults() {
        assertFailsWith(fixture("truncated.xml"), Reason.PARSE_ERROR);
    }

    /** Stronger than one fixture: no prefix of a real document may ever parse into a result. */
    @Test
    void everyPrefixOfAValidDocumentThrows() {
        String xml = fixture("normal-host.xml");
        int end = xml.indexOf("</nmaprun>");
        for (int cut = 0; cut < end; cut += 23) {
            assertFailsWith(xml.substring(0, cut), Reason.PARSE_ERROR);
        }
    }

    @Test
    void hostThatNmapGaveUpOnIsATimeoutNotAnEmptyResult() {
        // Real nmap 7.80 output for --host-timeout: host "up", no <ports> element, exit 0.
        String timedOut = fixture("no-open-ports.xml").replaceAll("(?s)<ports>.*</ports>", "");

        assertFailsWith(timedOut, Reason.TIMEOUT);
    }

    @Test
    void severalCollapsedStatesWithoutPortListsAreLeftOutAsUnknown() throws Exception {
        String twoGroups = fixture("normal-host.xml").replace("<ports><extraports state=\"closed\" count=\"1021\">",
                "<ports><extraports state=\"filtered\" count=\"500\"><extrareasons reason=\"no-response\" count=\"500\"/>"
                        + "</extraports><extraports state=\"closed\" count=\"521\">");

        ParsedScan scan = parser.parse(twoGroups);

        assertThat(scan.ports()).extracting(PortResult::port).containsExactlyInAnyOrder(22, 25, 80);
    }

    @Test
    void nmapReportedErrorIsAnNmapError() {
        String error = fixture("no-open-ports.xml").replace("exit=\"success\"", "exit=\"error\" errormsg=\"boom\"");

        assertFailsWith(error, Reason.NMAP_ERROR);
    }

    @Test
    void doctypeDeclaringAnExternalEntityIsRejected() {
        String xxe = """
                <?xml version="1.0"?>
                <!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
                <nmaprun version="&xxe;"><runstats><finished time="1" exit="success"/></runstats></nmaprun>
                """;

        assertFailsWith(xxe, Reason.PARSE_ERROR);
    }

    @Test
    void documentThatIsNotNmapOutputIsRejected() {
        assertFailsWith("<?xml version=\"1.0\"?><html><body/></html>", Reason.PARSE_ERROR);
    }

    private void assertFailsWith(String xml, Reason reason) {
        assertThatThrownBy(() -> parser.parse(xml))
                .isInstanceOfSatisfying(ScanExecutionException.class, e -> assertThat(e.reason()).isEqualTo(reason));
    }

    static String fixture(String name) {
        try {
            return Files.readString(Path.of(Objects.requireNonNull(
                    NmapXmlParserTest.class.getResource("/fixtures/" + name)).toURI()));
        } catch (Exception e) {
            throw new IllegalStateException("missing fixture " + name, e);
        }
    }
}
