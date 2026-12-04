package com.nabhishek.portscan.domain.diff;

public enum ChangeType {
    /** Was not OPEN, now is. Something new is reachable: the most important change to show. */
    NEWLY_OPEN,
    /** Was OPEN, now isn't (CLOSED, FILTERED, ...). Something stopped being reachable. */
    NEWLY_CLOSED,
    /** Neither side OPEN, but the state moved, e.g. CLOSED -> FILTERED: a firewall rule changed. */
    STATE_CHANGED,
    /** Same state, different service name. */
    SERVICE_CHANGED,
    /** Same state and service, different product/version string. */
    VERSION_CHANGED
}
