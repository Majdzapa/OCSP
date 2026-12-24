FROM ubuntu:24.04

# Install SoftHSM2, OpenSC, OpenSSL, p11-kit, curl
RUN apt-get update && apt-get install -y --no-install-recommends \
    softhsm2 \
    opensc \
    openssl \
    p11-kit \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Configure default SoftHSM directories & dedicated non-root user (UID/GID 10001 shared with ocsp-responder)
RUN mkdir -p /etc/softhsm2 /var/lib/softhsm/tokens /run/p11-kit /scripts \
    && echo "directories.tokendir = /var/lib/softhsm/tokens" > /etc/softhsm2/softhsm2.conf \
    && echo "objectstore.backend = file" >> /etc/softhsm2/softhsm2.conf \
    && echo "log.level = INFO" >> /etc/softhsm2/softhsm2.conf \
    && groupadd -g 10001 ocsp \
    && useradd -u 10001 -g 10001 -M -s /sbin/nologin ocsp

COPY hsm/init-hsm.sh /scripts/init-hsm.sh
RUN chmod 750 /scripts/init-hsm.sh \
    && chown -R 10001:10001 /etc/softhsm2 /var/lib/softhsm /run/p11-kit /scripts

USER 10001:10001

ENV SOFTHSM2_CONF=/etc/softhsm2/softhsm2.conf
# Default values only — override all of these via environment variables in docker-compose or Kubernetes secrets.
# Never ship production PIN values as Dockerfile defaults.
ENV HSM_TOKEN_LABEL=ocsp-signing
ENV HSM_SECONDARY_TOKEN_LABEL=ocsp-signing-2
ENV HSM_PIN=changeme-pin
ENV HSM_SO_PIN=changeme-sopin
ENV HSM_PKCS11_LIBRARY=/usr/lib/softhsm/libsofthsm2.so
ENV HSM_P11KIT_SOCKET=""

WORKDIR /var/lib/softhsm

# Healthy once the tokens exist (and p11-kit socket if configured)
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=6 \
  CMD softhsm2-util --show-slots | grep -q "Label:.*${HSM_TOKEN_LABEL}" && ( [ -z "${HSM_SECONDARY_TOKEN_LABEL}" ] || softhsm2-util --show-slots | grep -q "Label:.*${HSM_SECONDARY_TOKEN_LABEL}" ) && ( [ -z "${HSM_P11KIT_SOCKET}" ] || [ -S "${HSM_P11KIT_SOCKET}" ] ) || exit 1

ENTRYPOINT ["/scripts/init-hsm.sh"]

