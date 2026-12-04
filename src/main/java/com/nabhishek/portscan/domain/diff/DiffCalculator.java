package com.nabhishek.portscan.domain.diff;

/** Compares two completed scans of the same host. Pure function: no I/O, no clock, no framework. */
public final class DiffCalculator {

    public ScanDiff compare(ScanSnapshot previous, ScanSnapshot current) {
        throw new UnsupportedOperationException("not implemented yet");
    }

    public ScanDiff insufficientHistory(ScanSnapshot onlyScan) {
        throw new UnsupportedOperationException("not implemented yet");
    }
}
