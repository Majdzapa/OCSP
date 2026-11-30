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
}

