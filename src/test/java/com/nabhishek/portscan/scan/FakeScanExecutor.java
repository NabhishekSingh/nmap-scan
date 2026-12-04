package com.nabhishek.portscan.scan;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The test double behind the ScanExecutor seam: no nmap, no network, no privileges. It returns
 * nmap-7.80-shaped XML, so the real parser (including <extraports> expansion) and the real diff
 * run end to end in the integration tests.
 */
public class FakeScanExecutor implements ScanExecutor {

    private final Map<String, Deque<String>> scripted = new ConcurrentHashMap<>();
    private final List<ScanCommand> received = new CopyOnWriteArrayList<>();
    private volatile Duration delay = Duration.ZERO;

    /** The next scans of {@code target} return these documents, in order; then the default. */
    public void willReturn(String target, String... xmlDocuments) {
        scripted.computeIfAbsent(target, t -> new ArrayDeque<>()).addAll(List.of(xmlDocuments));
    }

    /** Make every scan take this long, so concurrent execution is observable. */
    public void takes(Duration scanDuration) {
        this.delay = scanDuration;
    }

    public List<ScanCommand> received() {
        return List.copyOf(received);
    }

    @Override
    public ScanOutput execute(ScanCommand command) throws ScanExecutionException {
        received.add(command);
        try {
            Thread.sleep(delay);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScanExecutionException(ScanExecutionException.Reason.INTERRUPTED, "interrupted");
        }
        Deque<String> queue = scripted.get(command.target().value());
        String xml = queue != null && !queue.isEmpty() ? queue.poll()
                : nmapXml(command.portRange().asSpec(), Map.of(22, "open"));
        return new ScanOutput(xml, 0, delay);
    }

    /**
     * A TCP connect scan as nmap 7.80 writes it: ports in {@code listed} appear individually,
     * every other port in {@code range} is folded into one <extraports state="closed">.
     */
    public static String nmapXml(String range, Map<Integer, String> listed) {
        String[] bounds = range.split("-");
        int total = Integer.parseInt(bounds[1]) - Integer.parseInt(bounds[0]) + 1;
        int folded = total - listed.size();
        long now = Instant.now().getEpochSecond();
        StringBuilder ports = new StringBuilder();
        new TreeMap<>(listed).forEach((port, state) -> ports.append(
                "<port protocol=\"tcp\" portid=\"%d\"><state state=\"%s\" reason=\"syn-ack\" reason_ttl=\"0\"/></port>\n"
                        .formatted(port, state)));
        return """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE nmaprun>
                <nmaprun scanner="nmap" args="nmap (fake)" start="%d" version="7.80" xmloutputversion="1.04">
                <scaninfo type="connect" protocol="tcp" numservices="%d" services="%s"/>
                <host starttime="%d" endtime="%d"><status state="up" reason="user-set" reason_ttl="0"/>
                <address addr="127.0.0.1" addrtype="ipv4"/>
                <ports><extraports state="closed" count="%d"><extrareasons reason="conn-refused" count="%d"/></extraports>
                %s</ports>
                </host>
                <runstats><finished time="%d" elapsed="0.01" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
                </nmaprun>
                """.formatted(now, total, range, now, now, folded, folded, ports, now);
    }
}
