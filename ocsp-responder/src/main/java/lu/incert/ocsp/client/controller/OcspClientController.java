package lu.incert.ocsp.client.controller;

import lu.incert.ocsp.client.config.OcspClientProperties;
import lu.incert.ocsp.client.dto.OcspCheckRequest;
import lu.incert.ocsp.client.dto.OcspCheckResult;
import lu.incert.ocsp.client.service.OcspClientService;
import lu.incert.ocsp.shared.config.OpenApiConfig;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/client")
@RequiredArgsConstructor
@Tag(name = "OCSP Client & Tester", description = "RFC 6960 OCSP validation, nonce echo verification, and test utilities")
public class OcspClientController {

    private final OcspClientService clientService;

    private final OcspClientProperties clientProperties;

    @Operation(summary = "Perform OCSP validation check", description = "Constructs an RFC 6960 OCSPRequest (POST DER or GET base64url, with optional nonce), queries the responder, and cryptographically validates the response signature against the CA certificate")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Validation check completed with detailed diagnostic results",
                content = @Content(schema = @Schema(implementation = OcspCheckResult.class))),
        @ApiResponse(responseCode = "400", description = "Malformed check request")
    })
    @PostMapping("/check")
    public ResponseEntity<OcspCheckResult> checkCertificate(
            @io.swagger.v3.oas.annotations.parameters.RequestBody(description = "Check options including serial, nonce preference, and transport method", required = true)
            @RequestBody OcspCheckRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        boolean authenticated = auth != null && auth.isAuthenticated() && !(auth instanceof AnonymousAuthenticationToken);
        OcspCheckRequest effectiveRequest = request;
        String defaultUrl = clientProperties.getDefaultResponderUrl();
        if (request.responderUrl() != null && !request.responderUrl().isBlank()
                && !request.responderUrl().trim().equals(defaultUrl)) {
            if (!authenticated) {
                // SSRF guard: unauthenticated public requests always target the configured local defaultResponderUrl
                effectiveRequest = new OcspCheckRequest(
                    request.serialHex(),
                    request.serialHexes(),
                    request.certificatePem(),
                    request.issuerPem(),
                    request.trustedResponderPem(),
                    request.includeNonce(),
                    request.method(),
                    defaultUrl
                );
            } else {
                boolean isAdmin = auth.getAuthorities().stream()
                        .anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));
                if (!isAdmin) {
                    throw new org.springframework.security.access.AccessDeniedException(
                            "Only ROLE_ADMIN may specify a custom responderUrl");
                }
                validateCustomResponderUrl(request.responderUrl().trim());
            }
        }
        OcspCheckResult result = clientService.check(effectiveRequest);
        return ResponseEntity.ok(result);
    }

    private static void validateCustomResponderUrl(String rawUrl) {
        try {
            java.net.URI uri = java.net.URI.create(rawUrl);
            String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(java.util.Locale.ROOT) : "";
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                throw new IllegalArgumentException("responderUrl must use http or https scheme");
            }
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                throw new IllegalArgumentException("responderUrl must contain a valid host");
            }
            java.net.InetAddress[] addresses = java.net.InetAddress.getAllByName(host);
            for (java.net.InetAddress addr : addresses) {
                if (addr.isAnyLocalAddress()
                        || addr.isLoopbackAddress()
                        || addr.isLinkLocalAddress()
                        || addr.isSiteLocalAddress()
                        || addr.isMulticastAddress()) {
                    throw new IllegalArgumentException("responderUrl resolves to a restricted internal or link-local address");
                }
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid responderUrl: " + e.getMessage());
        }
    }

    @Operation(summary = "Get client configuration info", description = "Returns service version, default responder URL, and RFC specifications supported")
    @ApiResponse(responseCode = "200", description = "Service metadata")
    @GetMapping("/info")
    public ResponseEntity<Map<String, Object>> getInfo() {
        clientService.recordClientSpan(
                "ocsp.client.info",
                io.opentelemetry.api.trace.SpanKind.SERVER,
                Map.of("http.route", "/api/v1/client/info", "ocsp.client.default_responder_url", String.valueOf(clientProperties.getDefaultResponderUrl()))
        );
        return ResponseEntity.ok(Map.of(
            "service", "Incert OCSP Client & Testing Service",
            "version", "3.0.0",
            "defaultResponderUrl", clientProperties.getDefaultResponderUrl(),
            "rfcCompliance", List.of("RFC 6960 (OCSP)", "RFC 8954 (Nonce Extension)")
        ));
    }

    @Operation(summary = "Get certificate test presets", description = "Returns list of predefined test certificates (good, revoked, hold) for quick UI testing")
    @ApiResponse(responseCode = "200", description = "List of preset certificates")
    @GetMapping("/presets")
    public ResponseEntity<List<Map<String, String>>> getPresets() {
        clientService.recordClientSpan(
                "ocsp.client.presets",
                io.opentelemetry.api.trace.SpanKind.SERVER,
                Map.of("http.route", "/api/v1/client/presets")
        );
        return ResponseEntity.ok(List.of(
            Map.of("label", "ee-01 (Expected: GOOD)", "serialHex", "00b59d41baf78afe0de1bbe7ae28c0450f"),
            Map.of("label", "ee-02 (Expected: REVOKED)", "serialHex", "008a5232e619344f2ebdb9b35f93e6a70d"),
            Map.of("label", "ee-03 (Expected: HOLD / GOOD)", "serialHex", "00dcd6e3751e8e68a43f3fc6561007e833")
        ));
    }
}

