# Stage 1: Build React 18 Admin Console & Public OCSP Client (ocsp-console)
FROM node:20-alpine AS frontend-build
WORKDIR /app

COPY ocsp-console/package.json ocsp-console/yarn.lock ./
RUN yarn install --frozen-lockfile

COPY ocsp-console/ ./
ENV VITE_API_BASE_URL=""
ENV VITE_AUTH_BASE_URL=""
RUN yarn build

# Stage 2: Pure Java Maven build of ocsp-responder with embedded React SPA + Antora docs
FROM maven:3.9-eclipse-temurin-25 AS build
WORKDIR /build

COPY ocsp-responder/pom.xml ./pom.xml
COPY ocsp-responder/src ./src

# Embed compiled React frontend under /console/** and Antora docs under /docs/**
RUN rm -rf ./src/main/resources/static/*
COPY --from=frontend-build /app/dist/ ./src/main/resources/static/console/
COPY build/site/ ./src/main/resources/static/docs/

RUN --mount=type=cache,target=/root/.m2 mvn package -Dmaven.test.skip=true --batch-mode

# Stage 3: Runtime image with SoftHSM2 PKCS#11 library and unified JAR (non-root JRE)
FROM eclipse-temurin:25-jre-jammy

RUN apt-get update && apt-get install -y --no-install-recommends \
    softhsm2 \
    p11-kit-modules \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/lib/pkcs11 /var/lib/softhsm/tokens /etc/softhsm2 /run/p11-kit \
    && ln -sf /usr/lib/*/pkcs11/p11-kit-client.so /usr/lib/pkcs11/p11-kit-client.so \
    && groupadd -g 10001 ocsp \
    && useradd -u 10001 -g 10001 -M -s /sbin/nologin ocsp

WORKDIR /app

COPY --from=build /build/target/ocsp-responder-*.jar /app/app.jar
RUN chown -R 10001:10001 /app /var/lib/softhsm /etc/softhsm2 /run/p11-kit

USER 10001:10001

ENV SOFTHSM2_CONF=/etc/softhsm2/softhsm2.conf

ENTRYPOINT ["java", \
  "--enable-native-access=ALL-UNNAMED", \
  "-XX:+UseContainerSupport", \
  "-XX:MaxRAMPercentage=75.0", \
  "-Djava.security.egd=file:/dev/./urandom", \
  "-jar", "/app/app.jar"]
 