package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.ScanType;
import com.nabhishek.portscan.domain.Target;
import com.nabhishek.portscan.domain.TargetType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class NmapCommandBuilderTest {

    private static final Target HOST = new Target("scanme.nmap.org", TargetType.HOSTNAME);

    private final NmapCommandBuilder builder = new NmapCommandBuilder();

    @ParameterizedTest
    @EnumSource(ScanType.class)
    void targetIsTheFinalAndOnlyTargetElement(ScanType type) throws Exception {
        List<String> argv = builder.build(command(HOST, InetAddress.getByName("45.33.32.156"), type, "1-1024"));

        assertThat(argv.getLast()).isEqualTo("45.33.32.156");
        assertThat(argv).filteredOn("45.33.32.156"::equals).hasSize(1);
    }

    @ParameterizedTest
    @EnumSource(ScanType.class)
    void noElementContainsWhitespace(ScanType type) {
        assertThat(builder.build(command(HOST, null, type, "1-65535")))
                .allSatisfy(arg -> assertThat(arg).doesNotContainPattern("\\s"));
    }

    @Test
    void startsWithTheNmapBinary() {
        assertThat(builder.build(command(HOST, null, ScanType.TCP_CONNECT, "1-1024")).getFirst()).isEqualTo("nmap");
    }

    @Test
    void scansTheResolvedAddressRatherThanTheHostname() throws Exception {
        List<String> argv = builder.build(command(HOST, InetAddress.getByName("45.33.32.156"), ScanType.TCP_CONNECT, "1-1024"));

        assertThat(argv).doesNotContain("scanme.nmap.org");
    }

    @Test
    void fallsBackToTheTargetValueWhenNothingWasResolved() {
        assertThat(builder.build(command(HOST, null, ScanType.TCP_CONNECT, "1-1024")).getLast()).isEqualTo("scanme.nmap.org");
    }

    @ParameterizedTest
    @CsvSource({"TCP_CONNECT, -sT", "TCP_SYN, -sS", "UDP, -sU"})
    void mapsScanTypeToItsFlag(ScanType type, String flag) {
        List<String> argv = builder.build(command(HOST, null, type, "1-1024"));

        assertThat(argv).contains(flag);
        assertThat(argv).filteredOn(arg -> arg.matches("-s[A-Z]")).containsExactly(flag);
    }

    @ParameterizedTest
    @CsvSource({"1-1024, 1-1024", "80, 80-80", "1-65535, 1-65535"})
    void mapsPortRangeToTheDashPOption(String spec, String expected) {
        assertThat(builder.build(command(HOST, null, ScanType.TCP_CONNECT, spec))).containsSequence("-p", expected);
    }

    @Test
    void alwaysRequestsXmlOnStdoutSkipsHostDiscoveryAndSetsAHostTimeout() {
        List<String> argv = builder.build(command(HOST, null, ScanType.TCP_CONNECT, "1-1024"));

        assertThat(argv).containsSequence("-oX", "-");
        assertThat(argv).contains("-Pn");
        assertThat(argv).containsSequence("--host-timeout", "120s");
    }

    @Test
    void addsTheIpv6FlagForIpv6Addresses() throws Exception {
        Target v6 = new Target("::1", TargetType.IPV6);

        assertThat(builder.build(command(v6, InetAddress.getByName("::1"), ScanType.TCP_CONNECT, "1-10"))).contains("-6");
        assertThat(builder.build(command(v6, null, ScanType.TCP_CONNECT, "1-10"))).contains("-6");
        assertThat(builder.build(command(HOST, null, ScanType.TCP_CONNECT, "1-10"))).doesNotContain("-6");
    }

    @Test
    void producesTheDocumentedShape() throws Exception {
        assertThat(builder.build(command(HOST, InetAddress.getByName("45.33.32.156"), ScanType.TCP_CONNECT, "1-1024")))
                .containsExactly("nmap", "-oX", "-", "-Pn", "--host-timeout", "120s", "-p", "1-1024", "-sT", "45.33.32.156");
    }

    @Test
    void commandRequiresScanTypeRangeAndTimeout() {
        assertThatThrownBy(() -> new ScanCommand(HOST, null, null, PortRange.parse("1-10"), Duration.ofSeconds(1)))
                .isInstanceOf(NullPointerException.class);
    }

    private static ScanCommand command(Target target, InetAddress ip, ScanType type, String range) {
        return new ScanCommand(target, ip, type, PortRange.parse(range), Duration.ofSeconds(120));
    }
}
