package lu.incert.ocsp.status.repository;

import lu.incert.ocsp.status.entity.CertificateStatus;
import lu.incert.ocsp.status.entity.RevocationStatus;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface RevocationStatusRepository extends JpaRepository<RevocationStatus, Long> {

    @Query("SELECT r FROM RevocationStatus r WHERE "
         + "r.issuerNameHash = :nameHash AND r.issuerKeyHash = :keyHash AND r.serialNumber = :serial")
    Optional<RevocationStatus> findByCertId(
        @Param("nameHash") byte[] issuerNameHash,
        @Param("keyHash") byte[] issuerKeyHash,
        @Param("serial") byte[] serialNumber);

    @Query("SELECT r FROM RevocationStatus r WHERE "
         + "r.issuerNameHashSha256 = :nameHash256 AND r.issuerKeyHashSha256 = :keyHash256 AND r.serialNumber = :serial")
    Optional<RevocationStatus> findBySha256CertId(
        @Param("nameHash256") byte[] issuerNameHashSha256,
        @Param("keyHash256") byte[] issuerKeyHashSha256,
        @Param("serial") byte[] serialNumber);

    @Query("SELECT COUNT(r) FROM RevocationStatus r WHERE "
         + "r.issuerNameHash = :nameHash AND r.issuerKeyHash = :keyHash")
    long countByIssuerHashes(
        @Param("nameHash") byte[] issuerNameHash,
        @Param("keyHash") byte[] issuerKeyHash);

    List<RevocationStatus> findBySerialNumber(byte[] serialNumber);

    List<RevocationStatus> findBySerialNumberIn(Collection<byte[]> serialNumbers);

    Page<RevocationStatus> findByStatus(CertificateStatus status, Pageable pageable);

    long countByStatus(CertificateStatus status);
}

