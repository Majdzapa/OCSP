package lu.incert.ocsp.responder.controller;

import jakarta.servlet.http.HttpServletRequest;
import lu.incert.ocsp.responder.service.OcspResponderService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * RFC 6960 HTTP endpoint for OCSP queries.
 * Standard POST (application/ocsp-request) and GET (/ocsp/{base64url}).
 */
@Slf4j
@RestController
@RequestMapping("/ocsp")
@RequiredArgsConstructor
@Tag(name = "OCSP Protocol", description = "RFC 6960 Online Certificate Status Protocol binary DER and base64url endpoints")
public class OcspResponderController {

    private static final String OCSP_REQUEST_CONTENT_TYPE = "application/ocsp-request";
    private static final String OCSP_RESPONSE_CONTENT_TYPE = "application/ocsp-response";

    private final OcspResponderService responderService;

    @Operation(
        summary = "Submit OCSP Request (POST)",
        description = "Standard RFC 6960 POST method. Consumes binary ASN.1 DER-encoded OCSPRequest and returns DER-encoded OCSPResponse signed dynamically via SoftHSM2 PKCS#11."
    )
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "OCSP response generated successfully",
                content = @Content(mediaType = "application/ocsp-response", schema = @Schema(type = "string", format = "binary"))),
        @ApiResponse(responseCode = "500", description = "Internal responder or signing error")
    })
    @PostMapping(consumes = OCSP_REQUEST_CONTENT_TYPE, produces = OCSP_RESPONSE_CONTENT_TYPE)
    public ResponseEntity<byte[]> handlePost(
            @io.swagger.v3.oas.annotations.parameters.RequestBody(description = "Binary DER ASN.1 OCSPRequest", required = true)
            @RequestBody byte[] requestBody) {
        log.debug("POST /ocsp — {} bytes", requestBody != null ? requestBody.length : 0);
        return toResponse(responderService.handle(requestBody));
    }

    @Operation(
        summary = "OCSP Signer Readiness Gate (Pattern A Load-Balancer Health Check)",
        description = "Returns HTTP 200 READY only when this node has an active signing certificate and its HSM slot is unlocked (ACTIVE) in memory. Returns HTTP 503 SERVICE_UNAVAILABLE when the HSM slot is LOCKED so the Load Balancer automatically drains /ocsp traffic away from locked nodes."
    )
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Node HSM is ACTIVE and ready to sign OCSP responses"),
        @ApiResponse(responseCode = "503", description = "Node HSM is LOCKED or no active signing certificate is configured")
    })
    @GetMapping(value = "/health", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<OcspResponderService.OcspReadinessStatus> checkOcspReadiness() {
        OcspResponderService.OcspReadinessStatus status = responderService.checkReadiness();
        HttpStatus httpStatus = status.ocspReady() ? HttpStatus.OK : HttpStatus.SERVICE_UNAVAILABLE;
        return ResponseEntity.status(httpStatus)
                .header("X-OCSP-Node", status.nodeId())
                .header("X-OCSP-Ready", String.valueOf(status.ocspReady()))
                .body(status);
    }

    @Operation(
        summary = "Submit OCSP Request (GET)",
        description = "RFC 6960 Appendix A.1.1 GET method. Accepts URL-encoded standard Base64 (+, /, =) or base64url DER OCSPRequest and returns DER OCSPResponse."
    )
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "OCSP response generated successfully",
                content = @Content(mediaType = "application/ocsp-response", schema = @Schema(type = "string", format = "binary"))),
        @ApiResponse(responseCode = "400", description = "Malformed base64/base64url request string"),
        @ApiResponse(responseCode = "500", description = "Internal responder or signing error")
    })
    @GetMapping(value = "/**", produces = OCSP_RESPONSE_CONTENT_TYPE)
    public ResponseEntity<byte[]> handleGetRequest(
            @Parameter(description = "URL-encoded Base64 or Base64URL DER OCSPRequest", required = false)
            HttpServletRequest request) {
        String uri = request.getRequestURI();
        String ctx = request.getContextPath();
        if (ctx != null && !ctx.isEmpty() && uri.startsWith(ctx)) {
            uri = uri.substring(ctx.length());
        }
        String prefix = "/ocsp/";
        String tail = uri.startsWith(prefix) ? uri.substring(prefix.length()) : "";
        return handleGet(tail);
    }

    /** Direct Base64 / Base64URL OCSP GET handler (supports RFC 6960 standard Base64 with %2B/%2F/= and multi-segment paths). */
    public ResponseEntity<byte[]> handleGet(String base64Request) {
        if (base64Request == null || base64Request.isBlank() || base64Request.contains("..")) {
            return ResponseEntity.badRequest().build();
        }
        log.debug("GET /ocsp/{}", base64Request.length() > 40 ? base64Request.substring(0, 40) + "..." : base64Request);
        try {
            byte[] derRequest = decodeBase64OcspRequest(base64Request);
            return toResponse(responderService.handle(derRequest));
        } catch (IllegalArgumentException e) {
            log.warn("Invalid Base64 in GET /ocsp: {}", e.getMessage());
            return ResponseEntity.badRequest().build();
        }
    }

    /**
     * Decodes RFC 6960 Appendix A.1.1 URL-encoded standard Base64 (preserving literal '+') as well as
     * base64url ('-'/'_') strings.
     */
    static byte[] decodeBase64OcspRequest(String rawTail) {
        String trimmed = rawTail.trim();
        while (trimmed.startsWith("/")) {
            trimmed = trimmed.substring(1);
        }
        String percentDecoded = percentDecodePreservingPlus(trimmed)
                .replace("\r", "")
                .replace("\n", "")
                .replace(' ', '+');
        if (percentDecoded.isEmpty()) {
            throw new IllegalArgumentException("Empty OCSP GET request payload");
        }
        if (percentDecoded.indexOf('-') >= 0 || percentDecoded.indexOf('_') >= 0) {
            return Base64.getUrlDecoder().decode(percentDecoded);
        }
        return Base64.getDecoder().decode(percentDecoded);
    }

    private static String percentDecodePreservingPlus(String input) {
        if (input.indexOf('%') < 0) {
            return input;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '%') {
                if (i + 2 >= input.length()) {
                    throw new IllegalArgumentException("Incomplete percent-encoding in OCSP GET path");
                }
                int hi = Character.digit(input.charAt(i + 1), 16);
                int lo = Character.digit(input.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("Invalid percent-encoding in OCSP GET path");
                }
                out.write((hi << 4) | lo);
                i += 2;
            } else {
                byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                out.write(utf8, 0, utf8.length);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private ResponseEntity<byte[]> toResponse(byte[] der) {
        if (der == null || der.length == 0) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
        return ResponseEntity.ok()
                .header("X-OCSP-Node", responderService.getNodeId())
                .contentType(MediaType.parseMediaType(OCSP_RESPONSE_CONTENT_TYPE))
                .body(der);
    }
}

