package com.nabhishek.portscan.integration;

import com.fasterxml.jackson.databind.JsonNode;
import com.nabhishek.portscan.scan.FakeScanExecutor;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ActiveProfiles;
import org.testcontainers.containers.PostgreSQLContainer;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;

/**
 * The demo script, as a test: scan a host, open a port, scan again, ask what changed.
 * Port 80 starts CLOSED inside nmap's folded <extraports>, which is the realistic case.
 */
@Tag("integration")
@ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class DiffEndpointIT {

    @TestConfiguration(proxyBeanMethods = false)
    static class Config {
        @Bean
        @ServiceConnection
        PostgreSQLContainer<?> postgres() {
            return new PostgreSQLContainer<>("postgres:16-alpine");
        }

        @Bean
        @Primary
        FakeScanExecutor fakeScanExecutor() {
            return new FakeScanExecutor();
        }
    }

    @Autowired
    TestRestTemplate http;

    @Autowired
    FakeScanExecutor scanner;

    @Test
    void portThatOpenedBetweenTwoScansIsReportedAsNewlyOpen() {
        String host = "10.0.0.1";
        scanner.willReturn(host,
                FakeScanExecutor.nmapXml("1-1024", Map.of(22, "open")),               // 80 folded into "closed"
                FakeScanExecutor.nmapXml("1-1024", Map.of(22, "open", 80, "open")));  // 80 now open

        String before = scanAndWait(host);
        JsonNode oneScan = http.getForObject("/api/v1/hosts/" + host + "/diff", JsonNode.class);
        assertThat(oneScan.get("insufficientHistory").asBoolean()).isTrue();
        assertThat(oneScan.get("changes")).isEmpty();

        String after = scanAndWait(host);
        JsonNode diff = http.getForObject("/api/v1/hosts/" + host + "/diff", JsonNode.class);

        assertThat(diff.get("insufficientHistory").asBoolean()).isFalse();
        assertThat(diff.get("comparedRange").asText()).isEqualTo("1-1024");
        assertThat(diff.get("from").get("scanId").asText()).isEqualTo(before);
        assertThat(diff.get("to").get("scanId").asText()).isEqualTo(after);
        assertThat(diff.get("changes")).hasSize(1);
        JsonNode change = diff.get("changes").get(0);
        assertThat(change.get("port").asInt()).isEqualTo(80);
        assertThat(change.get("changeType").asText()).isEqualTo("NEWLY_OPEN");
        assertThat(change.get("previousState").asText()).isEqualTo("CLOSED");
        assertThat(change.get("currentState").asText()).isEqualTo("OPEN");

        // The same two scans chosen explicitly, in reverse: the port closed.
        JsonNode reversed = http.getForObject(
                "/api/v1/hosts/" + host + "/diff?from=" + after + "&to=" + before, JsonNode.class);
        assertThat(reversed.get("changes").get(0).get("changeType").asText()).isEqualTo("NEWLY_CLOSED");
    }

    @Test
    void scansOfAnotherHostCannotBeDiffedUnderThisOne() {
        String scanOfA = scanAndWait("10.0.0.2");
        String scanOfB = scanAndWait("10.0.0.3");

        ResponseEntity<JsonNode> response = http.getForEntity(
                "/api/v1/hosts/10.0.0.2/diff?from=" + scanOfA + "&to=" + scanOfB, JsonNode.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(response.getBody().get("type").asText()).endsWith("/not-found");
    }

    @Test
    void diffOfAHostNeverScannedIs404() {
        assertThat(http.getForEntity("/api/v1/hosts/10.0.0.99/diff", JsonNode.class).getStatusCode())
                .isEqualTo(HttpStatus.NOT_FOUND);
    }

    private String scanAndWait(String host) {
        JsonNode accepted = http.postForObject("/api/v1/scans",
                Map.of("targets", new String[]{host}, "portRange", "1-1024"), JsonNode.class);
        String scanId = accepted.get("scans").get(0).get("scanId").asText();
        Instant deadline = Instant.now().plusSeconds(10);
        while (Instant.now().isBefore(deadline)) {
            String status = http.getForObject("/api/v1/scans/" + scanId, JsonNode.class).get("status").asText();
            if (status.equals("COMPLETED")) {
                return scanId;
            }
            if (!status.equals("QUEUED") && !status.equals("RUNNING")) {
                return fail("scan " + scanId + " ended " + status);
            }
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return fail("scan " + scanId + " did not complete within 10s");
    }
}
