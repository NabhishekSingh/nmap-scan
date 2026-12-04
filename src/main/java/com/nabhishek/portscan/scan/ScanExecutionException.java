package com.nabhishek.portscan.scan;

import java.util.Locale;

/**
 * A scan could not produce a trustworthy result. The {@link Reason} is typed so the worker can
 * tell a timeout (TIMED_OUT) from a failure (FAILED), and so metrics get a stable tag.
 */
public class ScanExecutionException extends Exception {

    private static final int MAX_DETAIL = 500;

    public enum Reason {
        TIMEOUT, NMAP_ERROR, INSUFFICIENT_PRIVILEGE, PARSE_ERROR, UNRESOLVABLE, INTERRUPTED;

        /** Stable lower-case code, used in scan.failure_reason and as the metrics tag. */
        public String code() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    private final Reason reason;

    public ScanExecutionException(Reason reason, String detail) {
        this(reason, detail, null);
    }

    public ScanExecutionException(Reason reason, String detail, Throwable cause) {
        super(detail, cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }

    /** What we persist: "unresolvable", or "nmap_error: <detail>" truncated to a sane length. */
    public String failureReason() {
        String detail = getMessage();
        if (detail == null || detail.isBlank()) {
            return reason.code();
        }
        String full = reason.code() + ": " + detail.strip();
        return full.length() <= MAX_DETAIL ? full : full.substring(0, MAX_DETAIL) + "...";
    }
}
