package lu.incert.ocsp.signing.event;

/**
 * Domain event published by the {@code signing} module whenever a cluster-wide
 * HSM token deactivation or signer/key state change must be broadcast to all
 * responder instances (consumed by the {@code rabbitmq} fanout broadcaster so
 * {@code signing} stays decoupled from RabbitMQ per ArchUnit boundaries).
 */
public record ClusterControlBroadcastEvent(
        String action,
        String targetId,
        String scope
) {
    public static final String ACTION_TOKEN_DEACTIVATE = "TOKEN_DEACTIVATE";
    public static final String ACTION_SIGNER_SYNC = "SIGNER_SYNC";

    public static final String SCOPE_THIS_NODE = "THIS_NODE";
    public static final String SCOPE_ALL_NODES = "ALL_NODES";
}

