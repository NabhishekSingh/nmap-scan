package com.nabhishek.portscan.scan;

/**
 * The seam between "run a scan" and everything else. It exists for three reasons:
 * tests run with no nmap, no network and no privileges (FakeScanExecutor); supporting a
 * different scanner is a one-class change; and process management lives in exactly one place.
 */
public interface ScanExecutor {

    /** Runs the scan and returns its raw XML. Never returns partial output for a failed run. */
    ScanOutput execute(ScanCommand command) throws ScanExecutionException;
}
