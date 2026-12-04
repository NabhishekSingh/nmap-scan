package com.nabhishek.portscan.scan;

import java.time.Duration;

/** What the scanner printed to stdout, plus how it exited and how long it took. */
public record ScanOutput(String rawXml, int exitCode, Duration elapsed) {
}
