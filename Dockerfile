# ---------------------------------------------------------------------------
# Stage 1: build the jar
# ---------------------------------------------------------------------------
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /build

# Copy the POM on its own first so the dependency download is a cached layer
# that only rebuilds when pom.xml changes.
COPY pom.xml .
RUN mvn -B dependency:go-offline

COPY src ./src
# Tests are skipped on purpose. Unit tests run on the host / in CI; keeping them out
# of the image build keeps it fast and deterministic (and the integration tests need
# a Docker socket, which a build stage does not have).
RUN mvn -B clean package -DskipTests

# ---------------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------------
FROM eclipse-temurin:21-jre-jammy

RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Run as an unprivileged user. The default scan type is TCP_CONNECT (nmap -sT), which
# needs no raw sockets, so this container needs no root and no added capabilities.
# TCP_SYN (-sS) does need raw sockets: see README "Scan type and container privileges".
RUN useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin scanner
USER scanner

WORKDIR /app
COPY --from=build /build/target/portscan.jar /app/portscan.jar

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=40s --retries=5 \
  CMD curl -fsS http://localhost:8080/actuator/health || exit 1

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/portscan.jar"]
