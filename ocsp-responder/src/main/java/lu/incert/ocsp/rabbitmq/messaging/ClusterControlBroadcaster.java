package lu.incert.ocsp.rabbitmq.messaging;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import lu.incert.ocsp.rabbitmq.config.RabbitMqConfig;
import lu.incert.ocsp.signing.event.ClusterControlBroadcastEvent;
import lu.incert.ocsp.signing.service.CryptoDeviceService;
import lu.incert.ocsp.signing.service.SigningCertificateService;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import java.util.UUID;

/**
 * Multi-instance OCSP cluster control broadcaster using RabbitMQ fanout ({@code ocsp.cluster.control}).
 * <p>
 * Keeps {@code lu.incert.ocsp.signing} cleanly decoupled from RabbitMQ (ArchUnit rule) while
 * propagating cluster-wide token deactivations and signer/key activations instantly to all sibling
 * responder instances.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ClusterControlBroadcaster {

    private final String instanceId = UUID.randomUUID().toString();
    private final RabbitTemplate rabbitTemplate;
    private final CryptoDeviceService cryptoDeviceService;
    private final SigningCertificateService signingCertificateService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public record WireMessage(String originInstanceId, String action, String targetId, String scope) {}

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onLocalClusterControlEvent(ClusterControlBroadcastEvent event) {
        if (event == null || !ClusterControlBroadcastEvent.SCOPE_ALL_NODES.equalsIgnoreCase(event.scope())) {
            return;
        }
        try {
            String payload = objectMapper.writeValueAsString(
                    new WireMessage(instanceId, event.action(), event.targetId(), event.scope()));
            rabbitTemplate.convertAndSend(RabbitMqConfig.CLUSTER_CONTROL_EXCHANGE, "", payload);
            log.info("Broadcast cluster control event to '{}': action={}, targetId={}",
                    RabbitMqConfig.CLUSTER_CONTROL_EXCHANGE, event.action(), event.targetId());
        } catch (Exception e) {
            log.warn("Failed broadcasting cluster control event (action={}, targetId={}): {}",
                    event.action(), event.targetId(), e.getMessage());
        }
    }

    @RabbitListener(queues = "#{clusterControlQueue.name}")
    public void onClusterControlMessage(String rawJson) {
        try {
            WireMessage msg = objectMapper.readValue(rawJson, WireMessage.class);
            if (msg == null || instanceId.equals(msg.originInstanceId())) {
                return; // Ignore our own broadcast
            }
            if (ClusterControlBroadcastEvent.ACTION_TOKEN_DEACTIVATE.equals(msg.action())) {
                cryptoDeviceService.applyRemoteTokenDeactivate(msg.targetId());
            } else if (ClusterControlBroadcastEvent.ACTION_SIGNER_SYNC.equals(msg.action())) {
                signingCertificateService.reloadFromDatabase();
            }
        } catch (Exception e) {
            log.warn("Failed processing cluster control message: {}", e.getMessage());
        }
    }
}

