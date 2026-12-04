package com.nabhishek.portscan.domain;

public enum ScanStatus {
    QUEUED, RUNNING, COMPLETED, FAILED, TIMED_OUT;

    public boolean isActive() {
        return this == QUEUED || this == RUNNING;
    }
}
