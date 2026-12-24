package lu.incert.ocsp.auth.config;

import lu.incert.ocsp.auth.entity.AuthSource;
import lu.incert.ocsp.auth.security.InternalPrincipal;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Stateless converter extracting roles and claims directly from Keycloak JWT tokens
 * into the uniform {@link InternalPrincipal} (no database synchronization).
 */
public class KeycloakJwtAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    private final String clientId;

    public KeycloakJwtAuthenticationConverter() {
        this("ocsp-console");
    }

    public KeycloakJwtAuthenticationConverter(String clientId) {
        this.clientId = clientId;
    }

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        Set<String> tokenRoles = new HashSet<>();

        java.util.function.Consumer<String> addRole = r -> {
            if (r == null || r.isBlank()) return;
            String normalized = r.trim().toUpperCase();
            if (!normalized.startsWith("ROLE_")) {
                normalized = "ROLE_" + normalized;
            }
            tokenRoles.add(normalized);
        };

        Map<String, Object> realmAccess = jwt.getClaim("realm_access");
        if (realmAccess != null && realmAccess.get("roles") instanceof Collection<?> roles) {
            for (Object role : roles) addRole.accept(role.toString());
        }

        // Scope resource_access role extraction strictly to this application's configured clientId
        Map<String, Object> resourceAccess = jwt.getClaim("resource_access");
        if (resourceAccess != null && clientId != null && !clientId.isBlank()) {
            Object clientObj = resourceAccess.get(clientId);
            if (clientObj instanceof Map<?, ?> clientMap && clientMap.get("roles") instanceof Collection<?> roles) {
                for (Object role : roles) addRole.accept(role.toString());
            }
        }

        if (jwt.getClaim("roles") instanceof Collection<?> roles) {
            for (Object role : roles) addRole.accept(role.toString());
        }

        if (jwt.getClaim("groups") instanceof Collection<?> groups) {
            for (Object grp : groups) {
                String groupName = grp.toString().toLowerCase().replace("/", "").trim();
                switch (groupName) {
                    case "ocsp-administrators" -> tokenRoles.add("ROLE_ADMIN");
                    case "ocsp-agents", "ocsp-operators" -> tokenRoles.add("ROLE_AGENT");
                    case "ocsp-auditors" -> tokenRoles.add("ROLE_AUDITOR");
                    default -> { /* Ignore unmapped groups */ }
                }
            }
        }

        String username = jwt.getClaimAsString("preferred_username");
        if (username == null) username = jwt.getSubject();

        InternalPrincipal principal = new InternalPrincipal(
                jwt.getSubject(),
                username,
                jwt.getClaimAsString("email"),
                jwt.getClaimAsString("name"),
                "default",
                AuthSource.KEYCLOAK,
                tokenRoles
        );

        Collection<GrantedAuthority> authorities = principal.roles().stream()
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toSet());

        return new AbstractAuthenticationToken(authorities) {
            { setAuthenticated(true); }
            @Override public Object getCredentials() { return jwt; }
            @Override public Object getPrincipal() { return principal; }
            @Override public String getName() { return principal.username(); }
        };
    }
}
