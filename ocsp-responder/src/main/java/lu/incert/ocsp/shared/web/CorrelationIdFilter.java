package lu.incert.ocsp.shared.web;

import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

/**
 * Servlet filter that extracts or generates an {@code X-Correlation-Id} for every HTTP request,
 * binds it into SLF4J {@link MDC} under key {@code "correlationId"}, tags the active OpenTelemetry
 * {@link Span} with {@code correlation.id}, echoes {@code X-Correlation-Id} and {@code X-Trace-Id}
 * in the response headers, and clears MDC on completion.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class CorrelationIdFilter extends OncePerRequestFilter {

    public static final String CORRELATION_ID_HEADER = "X-Correlation-Id";
    public static final String TRACE_ID_HEADER = "X-Trace-Id";
    public static final String MDC_CORRELATION_ID_KEY = "correlationId";
    public static final String MDC_TRACE_ID_KEY = "traceId";
    private static final int MAX_CORRELATION_ID_LENGTH = 128;

    private final Tracer tracer;

    public CorrelationIdFilter() {
        this(null);
    }

    @Autowired
    public CorrelationIdFilter(@Autowired(required = false) Tracer tracer) {
        this.tracer = tracer;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String correlationId = resolveCorrelationId(request.getHeader(CORRELATION_ID_HEADER));
        MDC.put(MDC_CORRELATION_ID_KEY, correlationId);
        request.setAttribute(MDC_CORRELATION_ID_KEY, correlationId);
        response.setHeader(CORRELATION_ID_HEADER, correlationId);

        tagActiveSpanAndHeader(correlationId, response);

        try {
            filterChain.doFilter(request, response);
            tagActiveSpanAndHeader(correlationId, response);
        } finally {
            MDC.remove(MDC_CORRELATION_ID_KEY);
        }
    }

    private void tagActiveSpanAndHeader(String correlationId, HttpServletResponse response) {
        String traceId = MDC.get(MDC_TRACE_ID_KEY);
        if (tracer != null) {
            Span currentSpan = tracer.currentSpan();
            if (currentSpan != null) {
                currentSpan.tag("correlation.id", correlationId);
                if (traceId == null || traceId.isBlank()) {
                    traceId = currentSpan.context().traceId();
                }
            }
        }
        if (traceId != null && !traceId.isBlank() && !response.isCommitted()) {
            response.setHeader(TRACE_ID_HEADER, traceId);
        }
    }

    /**
     * Resolves the current request's correlation ID from MDC, request attributes, or request header,
     * generating a new UUID if none is present.
     */
    public static String currentCorrelationId(HttpServletRequest request) {
        String fromMdc = MDC.get(MDC_CORRELATION_ID_KEY);
        if (fromMdc != null && !fromMdc.isBlank()) {
            return fromMdc;
        }
        if (request != null) {
            Object attr = request.getAttribute(MDC_CORRELATION_ID_KEY);
            if (attr instanceof String s && !s.isBlank()) {
                return s;
            }
            String header = request.getHeader(CORRELATION_ID_HEADER);
            if (header != null && !header.isBlank()) {
                return resolveCorrelationId(header);
            }
        }
        return UUID.randomUUID().toString();
    }

    static String resolveCorrelationId(String rawHeader) {
        if (rawHeader == null || rawHeader.isBlank()) {
            return UUID.randomUUID().toString();
        }
        // Strip control characters (CR/LF) to prevent log or header injection
        String cleaned = rawHeader.trim().replaceAll("[\\r\\n\\t\\p{Cntrl}]", "");
        if (cleaned.isEmpty()) {
            return UUID.randomUUID().toString();
        }
        if (cleaned.length() > MAX_CORRELATION_ID_LENGTH) {
            return cleaned.substring(0, MAX_CORRELATION_ID_LENGTH);
        }
        return cleaned;
    }
}
