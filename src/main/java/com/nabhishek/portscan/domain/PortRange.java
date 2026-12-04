package com.nabhishek.portscan.domain;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * A single contiguous, inclusive range of ports, e.g. 1-1024.
 * A port list like "22,80,443" is deliberately not supported: one range keeps
 * {@link #intersect} trivial, and intersect is what makes the diff sound.
 */
public record PortRange(int from, int to) {

    public static final int MIN_PORT = 1;
    public static final int MAX_PORT = 65535;

    private static final Pattern SPEC = Pattern.compile("\\d{1,5}(-\\d{1,5})?");

    public PortRange {
        if (from < MIN_PORT || to > MAX_PORT || from > to) {
            throw new IllegalArgumentException(
                    "Port range must satisfy 1 <= from <= to <= 65535, got " + from + "-" + to);
        }
    }

    /** Accepts "1-1024", or a single port "80" which becomes 80-80. */
    public static PortRange parse(String spec) {
        // The message deliberately does not echo the input back.
        if (spec == null || !SPEC.matcher(spec.strip()).matches()) {
            throw new IllegalArgumentException("Port range must look like '80' or '1-1024'");
        }
        String s = spec.strip();
        int dash = s.indexOf('-');
        if (dash < 0) {
            int port = Integer.parseInt(s);
            return new PortRange(port, port);
        }
        return new PortRange(Integer.parseInt(s.substring(0, dash)), Integer.parseInt(s.substring(dash + 1)));
    }

    /** The ports both ranges cover, or empty if they don't overlap at all. */
    public Optional<PortRange> intersect(PortRange other) {
        int lo = Math.max(from, other.from);
        int hi = Math.min(to, other.to);
        return lo <= hi ? Optional.of(new PortRange(lo, hi)) : Optional.empty();
    }

    public boolean contains(int port) {
        return port >= from && port <= to;
    }

    /**
     * Always "from-to", even for a single port, so "80" and "80-80" are stored identically and
     * the in-flight idempotency check (which compares this string) treats them as the same request.
     */
    public String asSpec() {
        return from + "-" + to;
    }

    @Override
    public String toString() {
        return asSpec();
    }
}
