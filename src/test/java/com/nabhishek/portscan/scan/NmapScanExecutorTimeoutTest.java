package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.scan.ScanExecutionException.Reason;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Process management, proven without nmap, network or privileges. The child is `sleep` or a tiny
 * shell script standing in for nmap; production code itself never goes through a shell.
 */
class NmapScanExecutorTimeoutTest {

    private static final Duration TIMEOUT = Duration.ofMillis(500);

    private final NmapScanExecutor executor = new NmapScanExecutor(new NmapCommandBuilder());

    @Test
    void timesOutWithinTheConfiguredWindowAndTheProcessIsDeadAfterwards() {
        long start = System.nanoTime();

        assertThatThrownBy(() -> executor.run(List.of("sleep", "30"), TIMEOUT))
                .isInstanceOfSatisfying(ScanExecutionException.class, e -> assertThat(e.reason()).isEqualTo(Reason.TIMEOUT));

        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
        assertThat(ProcessHandle.current().children()
                .filter(p -> p.info().command().orElse("").endsWith("sleep"))
                .filter(ProcessHandle::isAlive)).isEmpty();
    }

    @Test
    void timeoutAlsoKillsGrandchildren(@TempDir Path dir) throws Exception {
        Path pidFile = dir.resolve("grandchild.pid");
        List<String> spawnsAGrandchild = List.of("sh", "-c", "sleep 30 & echo $! > " + pidFile + "; wait");

        assertThatThrownBy(() -> executor.run(spawnsAGrandchild, TIMEOUT)).isInstanceOf(ScanExecutionException.class);

        long grandchild = Long.parseLong(Files.readString(pidFile).strip());
        assertThat(ProcessHandle.of(grandchild).map(ProcessHandle::isAlive).orElse(false)).isFalse();
    }

    @Test
    void childWritingMegabytesToStderrDoesNotDeadlock() throws Exception {
        List<String> noisy = List.of("sh", "-c", "head -c 2000000 /dev/zero | tr '\\0' x >&2; echo done");

        ScanOutput output = executor.run(noisy, Duration.ofSeconds(10));

        assertThat(output.rawXml()).isEqualTo("done\n");
        assertThat(output.elapsed()).isLessThan(Duration.ofSeconds(5));
    }

    @Test
    void insufficientPrivilegeIsATypedFailureNamingTheFix() {
        List<String> nmapWithoutRoot = List.of("sh", "-c",
                "echo 'You requested a scan type which requires root privileges.' >&2; echo 'QUITTING!' >&2; exit 1");

        assertThatThrownBy(() -> executor.run(nmapWithoutRoot, TIMEOUT))
                .isInstanceOfSatisfying(ScanExecutionException.class, e -> {
                    assertThat(e.reason()).isEqualTo(Reason.INSUFFICIENT_PRIVILEGE);
                    assertThat(e.getMessage()).contains("CAP_NET_RAW").contains("TCP_CONNECT");
                });
    }

    /** Root but without CAP_NET_RAW (e.g. cap_drop: [ALL] and no cap_add): a different message. */
    @Test
    void rootWithoutRawSocketCapabilityIsAlsoInsufficientPrivilege() {
        List<String> rootWithoutNetRaw = List.of("sh", "-c", "echo 'dnet: Failed to open device eth0' >&2; exit 1");

        assertThatThrownBy(() -> executor.run(rootWithoutNetRaw, TIMEOUT))
                .isInstanceOfSatisfying(ScanExecutionException.class,
                        e -> assertThat(e.reason()).isEqualTo(Reason.INSUFFICIENT_PRIVILEGE));
    }

    @Test
    void nonZeroExitIsAnNmapErrorCarryingStderr() {
        assertThatThrownBy(() -> executor.run(List.of("sh", "-c", "echo 'Unknown argument' >&2; exit 2"), TIMEOUT))
                .isInstanceOfSatisfying(ScanExecutionException.class, e -> {
                    assertThat(e.reason()).isEqualTo(Reason.NMAP_ERROR);
                    assertThat(e.getMessage()).contains("exited with 2").contains("Unknown argument");
                });
    }

    @Test
    void missingBinaryIsAnNmapErrorNotACrash() {
        assertThatThrownBy(() -> executor.run(List.of("no-such-binary-for-portscan-tests"), TIMEOUT))
                .isInstanceOfSatisfying(ScanExecutionException.class, e -> assertThat(e.reason()).isEqualTo(Reason.NMAP_ERROR));
    }
}
