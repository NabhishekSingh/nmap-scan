package com.nabhishek.portscan.domain;

import java.util.Locale;

/**
 * Mirrors nmap's port states exactly. Deliberately NOT a boolean:
 * OPEN -> FILTERED is a firewall change, which is precisely what the user story asks about.
 */
public enum PortState {
    OPEN, CLOSED, FILTERED, UNFILTERED, OPEN_FILTERED, CLOSED_FILTERED;

    /** "open|filtered" -> OPEN_FILTERED. */
    public static PortState fromNmap(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("nmap port state is missing");
        }
        try {
            return valueOf(raw.trim().toUpperCase(Locale.ROOT).replace('|', '_'));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Unknown nmap port state: " + raw, e);
        }
    }

    /** Only OPEN means something is accepting connections. OPEN_FILTERED is "can't tell". */
    public boolean isAccessible() {
        return this == OPEN;
    }
}
