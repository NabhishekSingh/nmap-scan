package com.nabhishek.portscan.integration;

import com.fasterxml.jackson.databind.JsonNode;
import com.nabhishek.portscan.scan.FakeScanExecutor;
import com.nabhishek.portscan.scan.ScanCommand;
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

import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;

/** POST two targets, watch both go QUEUED -> COMPLETED concurrently, read the results back. */
@Tag("integration")
@ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ScanLifecycleIT {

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
    void twoTargetsAreAcceptedScannedConcurrentlyAndStored() {
        scanner.takes(Duration.ofMillis(500));
        scanner.willReturn("127.0.0.1", FakeScanExecutor.nmapXml("1-1024", Map.of(22, "open", 80, "open")));

        // No portRange or scanType in the request: the configured defaults must apply.
        ResponseEntity<JsonNode> accepted = http.postForEntity("/api/v1/scans",
                Map.of("targets", new String[]{"127.0.0.1", "localhost"}), JsonNode.class);

        assertThat(accepted.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        JsonNode scans = accepted.getBody().get("scans");
        assertThat(scans).hasSize(2);
        assertThat(scans.findValuesAsText("deduplicated")).containsOnly("false");

        JsonNode first = awaitFinished(scans.get(0).get("scanId").asText());
        JsonNode second = awaitFinished(scans.get(1).get("scanId").asText());

        assertThat(first.get("status").asText()).isEqualTo("COMPLETED");
        assertThat(second.get("status").asText()).isEqualTo("COMPLETED");
        assertThat(first.get("portRange").asText()).isEqualTo("1-1024");
        assertThat(first.get("scanType").asText()).isEqualTo("TCP_CONNECT");
        assertThat(first.get("resolvedIp").asText()).isEqualTo("127.0.0.1");
        assertThat(first.get("openPorts")).extracting(JsonNode::asInt).containsExactly(22, 80);
        assertThat(first.get("ports")).hasSize(1024); // 2 listed + 1022 expanded from <extraports>

        // Concurrent, not sequential: each scan started before the other finished.
        assertThat(instant(first, "startedAt")).isBefore(instant(second, "completedAt"));
        assertThat(instant(second, "startedAt")).isBefore(instant(first, "completedAt"));

        // Resolution happened before execution, and nmap was handed the address.
        assertThat(scanner.received()).extracting(ScanCommand::resolvedIp).allSatisfy(ip ->
                assertThat(ip.getHostAddress()).isEqualTo("127.0.0.1"));

        JsonNode history = http.getForObject("/api/v1/hosts/127.0.0.1/scans", JsonNode.class);
        assertThat(history.get("scans")).hasSize(1);
        assertThat(history.get("scans").get(0).get("scanId").asText()).isEqualTo(first.get("scanId").asText());
    }

    @Test
    void invalidTargetRejectsTheWholeRequestWithProblemJson() {
        ResponseEntity<JsonNode> rejected = http.postForEntity("/api/v1/scans",
                Map.of("targets", new String[]{"10.9.9.9", "example.com; rm -rf /"}), JsonNode.class);

        assertThat(rejected.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(rejected.getHeaders().getContentType()).hasToString("application/problem+json");
        assertThat(rejected.getBody().get("type").asText()).endsWith("/invalid-target");
        // All-or-nothing: the valid target in the same request was not queued either.
        assertThat(http.getForEntity("/api/v1/hosts/10.9.9.9/scans", JsonNode.class).getStatusCode())
                .isEqualTo(HttpStatus.NOT_FOUND);
    }

    private JsonNode awaitFinished(String scanId) {
        Instant deadline = Instant.now().plusSeconds(10);
        while (Instant.now().isBefore(deadline)) {
            JsonNode scan = http.getForObject("/api/v1/scans/" + scanId, JsonNode.class);
            String status = scan.get("status").asText();
            if (!status.equals("QUEUED") && !status.equals("RUNNING")) {
                return scan;
            }
            sleep();
        }
        return fail("scan " + scanId + " did not finish within 10s");
    }

    private static Instant instant(JsonNode scan, String field) {
        return Instant.parse(scan.get(field).asText());
    }

    private static void sleep() {
        try {
            Thread.sleep(50);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
