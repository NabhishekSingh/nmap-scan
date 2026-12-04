package com.nabhishek.portscan.domain;

/** A validated scan target. Only {@code TargetValidator} should construct these from user input. */
public record Target(String value, TargetType type) {
}
