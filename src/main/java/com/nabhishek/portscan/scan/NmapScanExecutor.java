package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.scan.ScanExecutionException.Reason;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Runs nmap as a child process. All process management in the service lives in this class. */
@Component
public class NmapScanExecutor implements ScanExecutor {

    private static final Duration KILL_GRACE = Duration.ofSeconds(2);
    private static final ExecutorService PIPE_READERS = Executors.newVirtualThreadPerTaskExecutor();

    private final NmapCommandBuilder commandBuilder;

    public NmapScanExecutor(NmapCommandBuilder commandBuilder) {
        this.commandBuilder = commandBuilder;
    }

    @Override
    public ScanOutput execute(ScanCommand command) throws ScanExecutionException {
        return run(commandBuilder.build(command), command.timeout());
    }

    /** Package-private so the timeout test can run {@code sleep} instead of nmap. */
    ScanOutput run(List<String> argv, Duration timeout) throws ScanExecutionException {
        long startNanos = System.nanoTime();
        Process process;
        try {
            // An argument list straight to execve: never "sh -c", never a concatenated string.
            process = new ProcessBuilder(argv).redirectErrorStream(false).start();
            process.getOutputStream().close(); // nmap reads nothing from stdin
        } catch (IOException e) {
            throw new ScanExecutionException(Reason.NMAP_ERROR, "could not start " + argv.getFirst() + ": " + e.getMessage(), e);
        }

        // Drain stdout and stderr concurrently, while waiting. If we only read stdout after
        // waitFor(), a child that fills the stderr pipe buffer (~64 KiB) blocks on write and never
        // exits, so waitFor() hangs until the timeout: the classic ProcessBuilder deadlock.
        CompletableFuture<String> stdout = drain(process.getInputStream());
        CompletableFuture<String> stderr = drain(process.getErrorStream());

        try {
            if (!process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                kill(process);
                throw new ScanExecutionException(Reason.TIMEOUT, "scan did not finish within " + timeout.toSeconds() + "s");
            }
        } catch (InterruptedException e) {
            kill(process); // the worker is being shut down: don't leave nmap running behind us
            Thread.currentThread().interrupt();
            throw new ScanExecutionException(Reason.INTERRUPTED, "the service shut down mid-scan", e);
        }

        int exitCode = process.exitValue();
        Duration elapsed = Duration.ofNanos(System.nanoTime() - startNanos);
        if (exitCode != 0) {
            throw failure(exitCode, stderr.join());
        }
        return new ScanOutput(stdout.join(), exitCode, elapsed);
    }

    /**
     * nmap exits non-zero for genuine errors. Name the privilege case explicitly: it is the common
     * one. Non-root says "requires root privileges"; root without CAP_NET_RAW says
     * "dnet: Failed to open device eth0" (both observed from nmap 7.80 in this image).
     */
    private static ScanExecutionException failure(int exitCode, String stderr) {
        String err = stderr.strip();
        if (err.contains("requires root privileges") || err.contains("Failed to open device")
                || err.contains("Operation not permitted") || err.contains("raw socket")) {
            return new ScanExecutionException(Reason.INSUFFICIENT_PRIVILEGE,
                    "this scan type needs raw sockets (root with CAP_NET_RAW) and the service runs unprivileged;"
                            + " use TCP_CONNECT, or see README 'Scan type and container privileges'. nmap said: " + err);
        }
        return new ScanExecutionException(Reason.NMAP_ERROR, "nmap exited with " + exitCode + ": " + err);
    }

    /**
     * Ask politely, then insist. Descendants are collected first: once the parent dies its children
     * are re-parented and process.descendants() can no longer find them.
     */
    private static void kill(Process process) {
        List<ProcessHandle> descendants = process.descendants().toList();
        descendants.forEach(ProcessHandle::destroy);
        process.destroy();
        try {
            if (!process.waitFor(KILL_GRACE.toMillis(), TimeUnit.MILLISECONDS)) {
                process.destroyForcibly().waitFor(KILL_GRACE.toMillis(), TimeUnit.MILLISECONDS);
            }
        } catch (InterruptedException e) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
        }
        descendants.stream().filter(ProcessHandle::isAlive).forEach(ProcessHandle::destroyForcibly);
    }

    private static CompletableFuture<String> drain(InputStream stream) {
        return CompletableFuture.supplyAsync(() -> {
            try (stream) {
                return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }, PIPE_READERS);
    }
}
