package lu.incert.ocsp.status.service;

import lu.incert.ocsp.status.entity.CertificateStatus;
import lu.incert.ocsp.status.entity.RevocationReason;
import lu.incert.ocsp.status.entity.RevocationStatus;
import lu.incert.ocsp.status.dto.CertificateStatusUpdateCommand;
import lu.incert.ocsp.status.repository.RevocationStatusRepository;
import lu.incert.ocsp.shared.usecase.CanonicalizeSerialHexUseCase;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Reads and writes the replicated certificate status table.
 * No caching: every OCSP request reads the database directly.
 */
@Slf4j
@Service
public class CertificateStatusService {

    private final RevocationStatusRepository repository;
    private final MeterRegistry meterRegistry;
    private final ObservationRegistry observationRegistry;

    public CertificateStatusService(RevocationStatusRepository repository, MeterRegistry meterRegistry) {
        this(repository, meterRegistry, ObservationRegistry.NOOP);
    }

    @Autowired
    public CertificateStatusService(
            RevocationStatusRepository repository,
            MeterRegistry meterRegistry,
            @Autowired(required = false) ObservationRegistry observationRegistry) {
        this.repository = repository;
        this.meterRegistry = meterRegistry;
        this.observationRegistry = observationRegistry != null ? observationRegistry : ObservationRegistry.NOOP;
    }

    @Transactional(readOnly = true)
    public Optional<RevocationStatus> findByCertId(byte[] issuerNameHash, byte[] issuerKeyHash, byte[] serialNumber) {
        return findByCertId(OIWObjectIdentifiers.idSHA1, issuerNameHash, issuerKeyHash, serialNumber, null, null);
    }

    @Transactional(readOnly = true)
    public Optional<RevocationStatus> findByCertId(
            ASN1ObjectIdentifier hashAlgOid,
            byte[] issuerNameHash,
            byte[] issuerKeyHash,
            byte[] serialNumber,
            byte[] fallbackSha1NameHash,
            byte[] fallbackSha1KeyHash) {
        Observation obs = Observation.createNotStarted("ocsp.status.lookup", observationRegistry);
        if (serialNumber != null && serialNumber.length > 0) {
            obs.highCardinalityKeyValue("ocsp.cert.serial_hex", HexFormat.of().formatHex(serialNumber));
        }
        obs.start();
        try (Observation.Scope ignored = obs.openScope()) {
            Optional<RevocationStatus> found;
            if (OIWObjectIdentifiers.idSHA1.equals(hashAlgOid)
                    || (issuerNameHash != null && issuerNameHash.length == 20)) {
                found = repository.findByCertId(issuerNameHash, issuerKeyHash, serialNumber);
            } else if (NISTObjectIdentifiers.id_sha256.equals(hashAlgOid)
                    && issuerNameHash != null && issuerNameHash.length == 32
                    && issuerKeyHash != null && issuerKeyHash.length == 32) {
                found = repository.findBySha256CertId(issuerNameHash, issuerKeyHash, serialNumber);
                if (found.isEmpty() && fallbackSha1NameHash != null && fallbackSha1KeyHash != null) {
                    found = repository.findByCertId(fallbackSha1NameHash, fallbackSha1KeyHash, serialNumber);
                }
            } else if (fallbackSha1NameHash != null && fallbackSha1KeyHash != null) {
                found = repository.findByCertId(fallbackSha1NameHash, fallbackSha1KeyHash, serialNumber);
            } else {
                found = Optional.empty();
            }
            String verdict = found.map(r -> r.getStatus() != null ? r.getStatus().name() : "UNKNOWN").orElse("UNKNOWN");
            obs.lowCardinalityKeyValue("ocsp.cert.status", verdict);
            return found;
        } catch (RuntimeException e) {
            obs.error(e);
            throw e;
        } finally {
            obs.stop();
        }
    }

    @Transactional(readOnly = true)
    public Optional<RevocationStatus> findBySerialHex(String serialHex) {
        byte[] serial = parseSerial(serialHex);
        return repository.findBySerialNumber(serial).stream().findFirst();
    }

    @Transactional(readOnly = true)
    public List<RevocationStatus> findAllBySerialBytes(byte[] serial) {
        if (serial == null || serial.length == 0) {
            return List.of();
        }
        return repository.findBySerialNumber(serial);
    }

    @Transactional(readOnly = true)
    public long countByIssuerHashes(byte[] issuerNameHash, byte[] issuerKeyHash) {
        if (issuerNameHash == null || issuerKeyHash == null) {
            return 0L;
        }
        return repository.countByIssuerHashes(issuerNameHash, issuerKeyHash);
    }

    @Transactional(readOnly = true)
    public Page<RevocationStatus> findRevoked(int page, int size) {
        return repository.findByStatus(CertificateStatus.REVOKED,
            PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200), Sort.by("updatedAt").descending()));
    }

    @Transactional(readOnly = true)
    public Page<RevocationStatus> findPaged(int page, int size) {
        return repository.findAll(
            PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200), Sort.by("updatedAt").descending()));
    }

    @Transactional(readOnly = true)
    public long countAll() {
        return repository.count();
    }

    @Transactional(readOnly = true)
    public List<RevocationStatus> findAll() {
        return repository.findAll();
    }

    @Transactional(readOnly = true)
    public List<RevocationStatus> findBySerialNumbers(java.util.Collection<byte[]> serialNumbers) {
        if (serialNumbers == null || serialNumbers.isEmpty()) {
            return List.of();
        }
        return repository.findBySerialNumberIn(serialNumbers);
    }

    @Transactional(readOnly = true)
    public long countByStatus(CertificateStatus status) {
        return repository.countByStatus(status);
    }

    /**
     * Applies a status change coming from RabbitMQ or from reconciliation.
     * <p>
     * Ordering/idempotency rule based on the KMS per-certificate {@code sequence}:
     * <ul>
     *   <li>incoming sequence &lt; stored sequence → stale, ignored</li>
     *   <li>same sequence and same status/reason → duplicate delivery, ignored</li>
     *   <li>otherwise → applied</li>
     * </ul>
     *
     * @return true if the row was inserted or updated
     */
    @Transactional
    public boolean applyStatusChange(CertificateStatusUpdateCommand event) {
        byte[] nameHash = parseHex(event.issuerNameHashHex());
        byte[] keyHash = parseHex(event.issuerKeyHashHex());
        byte[] serial = parseSerial(event.serialNumberHex());
        RevocationReason reason = RevocationReason.parse(event.revocationReason());
        String reasonName = reason != null ? reason.name() : null;
        Instant now = Instant.now();

        Optional<RevocationStatus> existing = repository.findByCertId(nameHash, keyHash, serial);
        if (existing.isPresent()) {
            RevocationStatus row = existing.get();
            boolean stale = event.sequence() < row.getSequence();
            boolean duplicate = event.sequence() == row.getSequence()
                && row.getStatus() == event.status()
                && Objects.equals(row.getRevocationReason(), reasonName);
            if (stale || duplicate) {
                log.debug("Skipping {} event {} for serial={} (stored seq={}, incoming seq={})",
                    stale ? "stale" : "duplicate", event.eventId(), event.serialNumberHex(),
                    row.getSequence(), event.sequence());
                meterRegistry.counter("ocsp.sync.skipped").increment();
                return false;
            }
            row.setIssuerNameHash(nameHash);
            row.setIssuerKeyHash(keyHash);
            row.setStatus(event.status());
            row.setRevocationTime(event.status() == CertificateStatus.REVOKED ? event.revocationTime() : null);
            row.setRevocationReason(event.status() == CertificateStatus.REVOKED ? reasonName : null);
            row.setThisUpdate(now);
            row.setSourceEventId(event.eventId());
            row.setUpdatedAt(now);
            row.setSequence(event.sequence());
            repository.save(row);
        } else {
            repository.save(RevocationStatus.builder()
                .issuerNameHash(nameHash)
                .issuerKeyHash(keyHash)
                .serialNumber(serial)
                .status(event.status())
                .revocationTime(event.status() == CertificateStatus.REVOKED ? event.revocationTime() : null)
                .revocationReason(event.status() == CertificateStatus.REVOKED ? reasonName : null)
                .thisUpdate(now)
                .sourceEventId(event.eventId())
                .updatedAt(now)
                .sequence(event.sequence())
                .build());
        }
        log.info("Applied status change: eventId={} serial={} status={} seq={}",
            event.eventId(), event.serialNumberHex(), event.status(), event.sequence());
        meterRegistry.counter("ocsp.sync.applied").increment();
        return true;
    }

    static byte[] parseHex(String hex) {
        return CanonicalizeSerialHexUseCase.parseHexBytes(hex);
    }

    /**
     * Canonical serial form used for storage and lookup: minimal two's-complement bytes
     * (identical to {@link java.math.BigInteger#toByteArray()}, i.e. what an OCSP CertID yields).
     * Makes "00ab.." and "ab.." style hex inputs compare equal to the DER integer value.
     */
    public static byte[] parseSerial(String hex) {
        return CanonicalizeSerialHexUseCase.toCanonicalSerialBytes(hex);
    }
}

