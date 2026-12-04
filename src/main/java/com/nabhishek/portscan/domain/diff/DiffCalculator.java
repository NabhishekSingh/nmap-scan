package com.nabhishek.portscan.domain.diff;

import com.nabhishek.portscan.domain.PortRange;
import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.Protocol;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Compares two completed scans of the same host. Pure function: no I/O, no clock, no framework.
 * The caller decides WHICH two scans (the latest two, or two chosen by id); this class only
 * decides what changed between them.
 */
public final class DiffCalculator {

    private record PortKey(int port, Protocol protocol) {
    }

    private static final Comparator<PortKey> KEY_ORDER =
            Comparator.comparingInt(PortKey::port).thenComparing(PortKey::protocol);

    private static final Comparator<PortChange> CHANGE_ORDER =
            Comparator.comparingInt(PortChange::port).thenComparing(PortChange::protocol);

    public ScanDiff compare(ScanSnapshot previous, ScanSnapshot current) {
        Objects.requireNonNull(previous, "previous");
        Objects.requireNonNull(current, "current");
        // 5. A hostname that now resolves elsewhere is a different machine: flag it loudly.
        //    (Computed first because the early return below needs it.)
        boolean ipChanged = previous.resolvedIp() != null && current.resolvedIp() != null
                && !previous.resolvedIp().equals(current.resolvedIp());

        // 1. Only ports BOTH scans looked at can be compared. If scan A covered 1-1000 and scan B
        //    covered 1-100, port 443 is not "newly closed" in B: B never looked at it. Reporting it
        //    would send the engineer debugging a firewall after a change that never happened.
        Optional<PortRange> overlap = previous.portRange().intersect(current.portRange());
        if (overlap.isEmpty()) {
            return new ScanDiff(previous, current, null, ipChanged, false, List.of());
        }
        PortRange compared = overlap.get();

        // 2. Index each side by (port, protocol), keeping only ports inside the compared range.
        Map<PortKey, PortResult> before = index(previous, compared);
        Map<PortKey, PortResult> after = index(current, compared);

        // 3. Walk every port either side reported.
        Set<PortKey> union = new TreeSet<>(KEY_ORDER);
        union.addAll(before.keySet());
        union.addAll(after.keySet());
        List<PortChange> changes = new ArrayList<>();
        for (PortKey key : union) {
            PortResult was = before.get(key);
            PortResult now = after.get(key);
            if (was == null || now == null) {
                continue; // reported by one scan only: its state in the other is unknown, not changed
            }
            classify(was, now).ifPresent(type -> changes.add(new PortChange(key.port(), key.protocol(), type,
                    was.state(), now.state(), was.service(), now.service(), was.version(), now.version())));
        }

        // 6. Deterministic order: by port, then protocol.
        changes.sort(CHANGE_ORDER);
        return new ScanDiff(previous, current, compared, ipChanged, false, changes);
    }

    /** Fewer than two completed scans: nothing to compare yet. {@code onlyScan} may be null. */
    public ScanDiff insufficientHistory(ScanSnapshot onlyScan) {
        return new ScanDiff(null, onlyScan, null, false, true, List.of());
    }

    /** 4. Classification, first match wins. Accessible means OPEN. */
    private static Optional<ChangeType> classify(PortResult was, PortResult now) {
        if (!was.state().isAccessible() && now.state().isAccessible()) {
            return Optional.of(ChangeType.NEWLY_OPEN);
        }
        if (was.state().isAccessible() && !now.state().isAccessible()) {
            return Optional.of(ChangeType.NEWLY_CLOSED);
        }
        if (was.state() != now.state()) {
            return Optional.of(ChangeType.STATE_CHANGED);
        }
        if (bothKnownAndDifferent(was.service(), now.service())) {
            return Optional.of(ChangeType.SERVICE_CHANGED);
        }
        if (bothKnownAndDifferent(was.version(), now.version())) {
            return Optional.of(ChangeType.VERSION_CHANGED);
        }
        return Optional.empty();
    }

    /**
     * Same rule as for ports: null means nmap didn't say, and "unknown" is not a change.
     * Otherwise a scan that couldn't fingerprint a service would report every port as changed.
     */
    private static boolean bothKnownAndDifferent(String was, String now) {
        return was != null && now != null && !was.equals(now);
    }

    private static Map<PortKey, PortResult> index(ScanSnapshot snapshot, PortRange compared) {
        Map<PortKey, PortResult> byKey = new HashMap<>();
        for (PortResult port : snapshot.ports()) {
            if (compared.contains(port.port())) {
                byKey.put(new PortKey(port.port(), port.protocol()), port);
            }
        }
        return byKey;
    }
}
