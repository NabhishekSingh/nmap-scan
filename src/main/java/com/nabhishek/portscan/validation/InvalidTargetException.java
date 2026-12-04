package com.nabhishek.portscan.validation;

/**
 * A scan target failed validation. The offending input is kept separately from the message so
 * it is never written to logs verbatim (log injection) and the API layer can escape it before
 * echoing it back.
 */
public class InvalidTargetException extends RuntimeException {

    private final String rawInput;

    public InvalidTargetException(String rawInput, String reason) {
        super(reason);
        this.rawInput = rawInput;
    }

    public String rawInput() {
        return rawInput;
    }
}
