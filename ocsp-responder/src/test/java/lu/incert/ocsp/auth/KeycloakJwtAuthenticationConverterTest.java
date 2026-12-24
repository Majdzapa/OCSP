package lu.incert.ocsp.auth;

import lu.incert.ocsp.auth.config.KeycloakJwtAuthenticationConverter;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

class KeycloakJwtAuthenticationConverterTest {

    private final KeycloakJwtAuthenticationConverter converter = new KeycloakJwtAuthenticationConverter("ocsp-console");

    @Test
    void ignoresUnrelatedClientRolesSubstringGroupsAndHardcodedAdminUsername() {
        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject("sub-1")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .claim("preferred_username", "admin")
                .claim("groups", List.of("/non-admin-reviewers"))
                .claim("resource_access", Map.of("unrelated-app", Map.of("roles", List.of("admin"))))
                .build();

        AbstractAuthenticationToken auth = converter.convert(jwt);
        Set<String> authorities = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());

        assertThat(authorities).isEmpty();
    }

    @Test
    void extractsConfiguredClientRolesAndExactGroups() {
        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject("sub-2")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .claim("preferred_username", "alice")
                .claim("groups", List.of("/ocsp-operators"))
                .claim("resource_access", Map.of("ocsp-console", Map.of("roles", List.of("ROLE_AUDITOR"))))
                .build();

        AbstractAuthenticationToken auth = converter.convert(jwt);
        Set<String> authorities = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());

        assertThat(authorities).containsExactlyInAnyOrder("ROLE_AGENT", "ROLE_AUDITOR");
    }
}

