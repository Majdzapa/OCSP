package lu.incert.ocsp.rabbitmq.repository;

import lu.incert.ocsp.rabbitmq.entity.ReconciliationManifestState;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ReconciliationManifestStateRepository extends JpaRepository<ReconciliationManifestState, Short> {
}

