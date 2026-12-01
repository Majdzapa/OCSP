# =============================================================================
# Incert OCSP — Dockerized Apache JMeter 5.6.3 + BouncyCastle 1.78.1
# Zero host installation required; runs directly on Docker network `ocsp-net`.
# =============================================================================
FROM eclipse-temurin:21-jre-jammy

ARG JMETER_VERSION=5.6.3
ARG BC_VERSION=1.78.1

ENV JMETER_HOME=/opt/apache-jmeter-${JMETER_VERSION}
ENV PATH="${JMETER_HOME}/bin:${PATH}"
ENV JVM_ARGS="-Xms512m -Xmx2048m -XX:+UseG1GC -Djava.security.egd=file:/dev/./urandom"

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        ca-certificates \
        tar \
    && rm -rf /var/lib/apt/lists/* \
    && (curl -fsSL "https://dlcdn.apache.org/jmeter/binaries/apache-jmeter-${JMETER_VERSION}.tgz" \
        || curl -fsSL "https://downloads.apache.org/jmeter/binaries/apache-jmeter-${JMETER_VERSION}.tgz") \
        | tar -xz -C /opt \
    && curl -fsSL -o "${JMETER_HOME}/lib/ext/bcprov-jdk18on-${BC_VERSION}.jar" \
        "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/${BC_VERSION}/bcprov-jdk18on-${BC_VERSION}.jar" \
    && curl -fsSL -o "${JMETER_HOME}/lib/ext/bcutil-jdk18on-${BC_VERSION}.jar" \
        "https://repo1.maven.org/maven2/org/bouncycastle/bcutil-jdk18on/${BC_VERSION}/bcutil-jdk18on-${BC_VERSION}.jar" \
    && curl -fsSL -o "${JMETER_HOME}/lib/ext/bcpkix-jdk18on-${BC_VERSION}.jar" \
        "https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-jdk18on/${BC_VERSION}/bcpkix-jdk18on-${BC_VERSION}.jar"

WORKDIR /jmeter

ENTRYPOINT ["jmeter"]

