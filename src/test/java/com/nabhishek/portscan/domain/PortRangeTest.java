package com.nabhishek.portscan.domain;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PortRangeTest {

    @Test
    void parsesARange() {
        assertThat(PortRange.parse("1-1024")).isEqualTo(new PortRange(1, 1024));
    }

    @Test
    void parsesASinglePortAsARangeOfOne() {
        assertThat(PortRange.parse("80")).isEqualTo(new PortRange(80, 80));
    }

    @Test
    void singlePortAndEquivalentRangeHaveTheSameCanonicalSpec() {
        assertThat(PortRange.parse("80").asSpec()).isEqualTo(PortRange.parse("80-80").asSpec()).isEqualTo("80-80");
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", " ", "0-10", "10-5", "1-65536", "70000", "-1", "1-", "a-b",
            "22,80", "1 - 1024", "1-1024; rm -rf /", "123456"})
    void rejectsMalformedOrOutOfBoundsSpecs(String spec) {
        assertThatThrownBy(() -> PortRange.parse(spec)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void intersectOfNestedRangesIsTheInnerRange() {
        assertThat(new PortRange(1, 1000).intersect(new PortRange(1, 100))).contains(new PortRange(1, 100));
    }

    @Test
    void intersectOfOverlappingRangesIsTheOverlap() {
        assertThat(new PortRange(1, 500).intersect(new PortRange(400, 1000))).contains(new PortRange(400, 500));
    }

    @Test
    void intersectIsSymmetric() {
        PortRange a = new PortRange(1, 500);
        PortRange b = new PortRange(400, 1000);
        assertThat(a.intersect(b)).isEqualTo(b.intersect(a));
    }

    @Test
    void intersectOfRangesSharingOneBoundaryPortIsThatPort() {
        assertThat(new PortRange(1, 80).intersect(new PortRange(80, 443))).contains(new PortRange(80, 80));
    }

    @Test
    void intersectOfDisjointRangesIsEmpty() {
        assertThat(new PortRange(1, 100).intersect(new PortRange(101, 200))).isEmpty();
    }

    @Test
    void containsIsInclusiveAtBothEnds() {
        PortRange range = new PortRange(10, 20);
        assertThat(range.contains(10)).isTrue();
        assertThat(range.contains(20)).isTrue();
        assertThat(range.contains(9)).isFalse();
        assertThat(range.contains(21)).isFalse();
    }
}
