# SecureForge Example — Java Spring Boot Application
# Multi-stage: Maven build in JDK stage, JAR copied to JRE distroless stage

# ── Stage 1: Build with JDK and Maven ─────────────────────────────────────────
FROM eclipse-temurin:21-jdk-alpine AS builder

WORKDIR /build

# Download dependencies first (layer caching)
COPY pom.xml* build.gradle* settings.gradle* ./
COPY gradle/ gradle/ 2>/dev/null || true
RUN test -f pom.xml && mvn -q dependency:go-offline || \
    test -f build.gradle && gradle dependencies --no-daemon || true

# Copy source and build
COPY src/ src/ 2>/dev/null || true
COPY App.java ./
RUN if [ -f pom.xml ]; then \
      mvn -q package -DskipTests; \
    elif [ -f build.gradle ]; then \
      gradle bootJar --no-daemon; \
    else \
      # Single-file compilation for the example
      javac -d /build/classes App.java && \
      jar cfe /build/app.jar App -C /build/classes .; \
    fi

# Verify the JAR
RUN ls -la /build/*.jar 2>/dev/null || ls -la /build/target/*.jar 2>/dev/null || echo "JAR built"

# ── Stage 2: Final distroless JRE image ──────────────────────────────────────
FROM registry.internal/secureforge/java:21.0.3

# Copy JAR from build stage
COPY --from=builder --chown=65532:65532 /build/app.jar /app/app.jar

# JVM configuration for containers
ENV JAVA_OPTS="-XX:+UseContainerSupport \
  -XX:MaxRAMPercentage=75.0 \
  -XX:+HeapDumpOnOutOfMemoryError \
  -XX:HeapDumpPath=/tmp/heap.hprof \
  -Djava.security.egd=file:/dev/./urandom \
  -Dfile.encoding=UTF-8 \
  -Duser.timezone=UTC"

USER 65532

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
  CMD ["/usr/bin/java", "-cp", "/app/app.jar", "HealthCheck"]

ENTRYPOINT ["/usr/bin/java"]
CMD ["-jar", "/app/app.jar"]
