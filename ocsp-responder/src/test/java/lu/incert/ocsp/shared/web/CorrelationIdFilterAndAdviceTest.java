package lu.incert.ocsp.shared.web;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class CorrelationIdFilterAndAdviceTest {

    private final CorrelationIdFilter filter = new CorrelationIdFilter();
    private final GlobalExceptionHandler advice = new GlobalExceptionHandler();

    @Test
    void filterUsesIncomingXCorrelationIdHeaderPopulatesMdcAndCleansUpAfterwards() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/admin/signers");
        request.addHeader("X-Correlation-Id", "corr-12345");
        MockHttpServletResponse response = new MockHttpServletResponse();

        AtomicReference<String> mdcInsideFilter = new AtomicReference<>();
        FilterChain chain = (req, res) -> mdcInsideFilter.set(MDC.get("correlationId"));

        filter.doFilter(request, response, chain);

        assertThat(mdcInsideFilter.get()).isEqualTo("corr-12345");
        assertThat(response.getHeader("X-Correlation-Id")).isEqualTo("corr-12345");
        assertThat(MDC.get("correlationId")).isNull();
    }

    @Test
    void filterGeneratesUuidWhenHeaderIsMissing() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/ocsp");
        MockHttpServletResponse response = new MockHttpServletResponse();

        AtomicReference<String> mdcInsideFilter = new AtomicReference<>();
        FilterChain chain = (req, res) -> mdcInsideFilter.set(MDC.get("correlationId"));

        filter.doFilter(request, response, chain);

        assertThat(mdcInsideFilter.get())
                .isNotBlank()
                .matches("^[0-9a-fA-F-]{36}$");
        assertThat(response.getHeader("X-Correlation-Id")).isEqualTo(mdcInsideFilter.get());
        assertThat(MDC.get("correlationId")).isNull();
    }

    @Test
    void controllerAdviceIncludesCorrelationIdInBodyAndResponseHeader() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("PUT", "/api/v1/admin/signers/99/activate");
        request.addHeader("X-Correlation-Id", "req-corr-99");
        MockHttpServletResponse response = new MockHttpServletResponse();

        AtomicReference<ResponseEntity<Map<String, Object>>> adviceResult = new AtomicReference<>();
        FilterChain chain = (req, res) -> adviceResult.set(
                advice.handleIllegalState(new IllegalStateException("Token is LOCKED"), request)
        );

        filter.doFilter(request, response, chain);

        ResponseEntity<Map<String, Object>> entity = adviceResult.get();
        assertThat(entity.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(entity.getHeaders().getFirst("X-Correlation-Id")).isEqualTo("req-corr-99");
        assertThat(entity.getBody())
                .containsEntry("correlationId", "req-corr-99")
                .containsEntry("error", "Token is LOCKED")
                .containsEntry("status", 400)
                .containsEntry("path", "/api/v1/admin/signers/99/activate");
    }

    @Test
    void filterTagsActiveOpenTelemetrySpanWithCorrelationIdAndSetsXTraceIdHeader() throws Exception {
        io.micrometer.tracing.Tracer tracer = org.mockito.Mockito.mock(io.micrometer.tracing.Tracer.class);
        io.micrometer.tracing.Span span = org.mockito.Mockito.mock(io.micrometer.tracing.Span.class);
        io.micrometer.tracing.TraceContext traceContext = org.mockito.Mockito.mock(io.micrometer.tracing.TraceContext.class);
        org.mockito.Mockito.when(tracer.currentSpan()).thenReturn(span);
        org.mockito.Mockito.when(span.context()).thenReturn(traceContext);
        org.mockito.Mockito.when(traceContext.traceId()).thenReturn("4bf92f3577b34da6a3ce929d0e0e4736");

        CorrelationIdFilter tracedFilter = new CorrelationIdFilter(tracer);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/ocsp");
        request.addHeader("X-Correlation-Id", "otel-corr-777");
        MockHttpServletResponse response = new MockHttpServletResponse();

        tracedFilter.doFilter(request, response, (req, res) -> {});

        org.mockito.Mockito.verify(span, org.mockito.Mockito.atLeastOnce()).tag("correlation.id", "otel-corr-777");
        assertThat(response.getHeader("X-Correlation-Id")).isEqualTo("otel-corr-777");
        assertThat(response.getHeader("X-Trace-Id")).isEqualTo("4bf92f3577b34da6a3ce929d0e0e4736");
    }

    @Test
    void noResourceFoundReturnsNoContentForFaviconAndNotFoundForOtherPaths() {
        MockHttpServletRequest faviconReq = new MockHttpServletRequest("GET", "/favicon.ico");
        var faviconEx = new org.springframework.web.servlet.resource.NoResourceFoundException(
                org.springframework.http.HttpMethod.GET, "/favicon.ico", "favicon.ico");
        ResponseEntity<Map<String, Object>> faviconResp = advice.handleNoResourceFound(faviconEx, faviconReq);
        assertThat(faviconResp.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);

        MockHttpServletRequest missingReq = new MockHttpServletRequest("GET", "/nonexistent.js");
        var missingEx = new org.springframework.web.servlet.resource.NoResourceFoundException(
                org.springframework.http.HttpMethod.GET, "/nonexistent.js", "nonexistent.js");
        ResponseEntity<Map<String, Object>> missingResp = advice.handleNoResourceFound(missingEx, missingReq);
        assertThat(missingResp.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(missingResp.getBody()).containsEntry("status", 404);
    }

    @Test
    void badRequestJsonParseDoesNotLeakJacksonInternals() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/client/check");
        var ex = new org.springframework.http.converter.HttpMessageNotReadableException(
                "JSON parse error: Cannot map null into type boolean (set DeserializationConfig.DeserializationFeature)",
                new org.springframework.mock.http.MockHttpInputMessage(new byte[0]));
        ResponseEntity<Map<String, Object>> resp = advice.handleBadRequestBinding(ex, request);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(resp.getBody()).containsEntry("error", "Malformed request payload");
    }
}

