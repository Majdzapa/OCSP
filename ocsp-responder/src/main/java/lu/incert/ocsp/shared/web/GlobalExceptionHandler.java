package lu.incert.ocsp.shared.web;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.FieldError;
import org.springframework.web.ErrorResponseException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Global REST exception handler ({@code @RestControllerAdvice}) that enriches all error responses
 * with the active {@code correlationId} (from SLF4J {@code MDC} / {@code X-Correlation-Id}) and
 * echoes the {@code X-Correlation-Id} response header.
 */
@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidationException(
            MethodArgumentNotValidException ex,
            HttpServletRequest request) {
        Map<String, String> fieldErrors = new LinkedHashMap<>();
        for (FieldError fe : ex.getBindingResult().getFieldErrors()) {
            fieldErrors.putIfAbsent(fe.getField(), fe.getDefaultMessage() != null ? fe.getDefaultMessage() : "Invalid value");
        }
        String summary = fieldErrors.isEmpty()
                ? "Validation failed"
                : fieldErrors.entrySet().stream()
                        .map(e -> e.getKey() + ": " + e.getValue())
                        .collect(Collectors.joining("; "));
        log.warn("Request validation failed [path={}]: {}", safePath(request), summary);
        return buildResponse(HttpStatus.BAD_REQUEST, summary, request, fieldErrors);
    }

    @ExceptionHandler({
            HttpMessageNotReadableException.class,
            MissingServletRequestParameterException.class,
            MethodArgumentTypeMismatchException.class
    })
    public ResponseEntity<Map<String, Object>> handleBadRequestBinding(
            Exception ex,
            HttpServletRequest request) {
        String rawMsg = ex.getMessage() != null ? ex.getMessage() : "Malformed request";
        log.warn("Bad request [path={}]: {}", safePath(request), rawMsg);
        String clientMsg = (ex instanceof HttpMessageNotReadableException)
                ? "Malformed request payload"
                : rawMsg;
        return buildResponse(HttpStatus.BAD_REQUEST, clientMsg, request, null);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalArgument(
            IllegalArgumentException ex,
            HttpServletRequest request) {
        String msg = ex.getMessage() != null ? ex.getMessage() : "Invalid argument";
        HttpStatus status = isNotFoundMessage(msg) ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
        log.warn("Invalid argument [status={}, path={}]: {}", status.value(), safePath(request), msg);
        return buildResponse(status, msg, request, null);
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalState(
            IllegalStateException ex,
            HttpServletRequest request) {
        String msg = ex.getMessage() != null ? ex.getMessage() : "Illegal state";
        log.warn("Illegal state [path={}]: {}", safePath(request), msg);
        return buildResponse(HttpStatus.BAD_REQUEST, msg, request, null);
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> handleAccessDenied(
            AccessDeniedException ex,
            HttpServletRequest request) {
        log.warn("Access denied [path={}]: {}", safePath(request), ex.getMessage());
        return buildResponse(HttpStatus.FORBIDDEN, "Access denied", request, null);
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<Map<String, Object>> handleAuthenticationException(
            AuthenticationException ex,
            HttpServletRequest request) {
        log.warn("Authentication failed [path={}]: {}", safePath(request), ex.getMessage());
        return buildResponse(HttpStatus.UNAUTHORIZED, "Authentication required", request, null);
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Map<String, Object>> handleNoResourceFound(
            NoResourceFoundException ex,
            HttpServletRequest request) {
        String path = safePath(request);
        if ("/favicon.ico".equals(path)) {
            return ResponseEntity.noContent().build();
        }
        log.debug("Static resource not found [path={}]: {}", path, ex.getMessage());
        return buildResponse(HttpStatus.NOT_FOUND, "Resource not found", request, null);
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> handleMethodNotSupported(
            HttpRequestMethodNotSupportedException ex,
            HttpServletRequest request) {
        log.warn("Method not allowed [path={}]: {}", safePath(request), ex.getMessage());
        return buildResponse(HttpStatus.METHOD_NOT_ALLOWED, ex.getMessage(), request, null);
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> handleMediaTypeNotSupported(
            HttpMediaTypeNotSupportedException ex,
            HttpServletRequest request) {
        log.warn("Unsupported media type [path={}]: {}", safePath(request), ex.getMessage());
        return buildResponse(HttpStatus.UNSUPPORTED_MEDIA_TYPE, ex.getMessage(), request, null);
    }

    @ExceptionHandler(ErrorResponseException.class)
    public ResponseEntity<Map<String, Object>> handleErrorResponseException(
            ErrorResponseException ex,
            HttpServletRequest request) {
        HttpStatus status = HttpStatus.resolve(ex.getStatusCode().value());
        if (status == null) {
            status = HttpStatus.INTERNAL_SERVER_ERROR;
        }
        String msg = ex.getBody() != null && ex.getBody().getDetail() != null
                ? ex.getBody().getDetail()
                : status.getReasonPhrase();
        return buildResponse(status, msg, request, null);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleUnexpectedException(
            Exception ex,
            HttpServletRequest request) {
        String correlationId = CorrelationIdFilter.currentCorrelationId(request);
        log.error("Unhandled exception [correlationId={}, path={}]: {}",
                correlationId, safePath(request), ex.getMessage(), ex);
        return buildResponse(HttpStatus.INTERNAL_SERVER_ERROR, "Internal server error", request, null);
    }

    private ResponseEntity<Map<String, Object>> buildResponse(
            HttpStatus status,
            String errorMessage,
            HttpServletRequest request,
            Map<String, String> details) {
        String correlationId = CorrelationIdFilter.currentCorrelationId(request);
        String traceId = org.slf4j.MDC.get(CorrelationIdFilter.MDC_TRACE_ID_KEY);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("timestamp", Instant.now().toString());
        body.put("status", status.value());
        body.put("error", errorMessage);
        body.put("correlationId", correlationId);
        if (traceId != null && !traceId.isBlank()) {
            body.put("traceId", traceId);
        }
        if (request != null && request.getRequestURI() != null) {
            body.put("path", request.getRequestURI());
        }
        if (details != null && !details.isEmpty()) {
            body.put("details", details);
        }
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(status)
                .header(CorrelationIdFilter.CORRELATION_ID_HEADER, correlationId);
        if (traceId != null && !traceId.isBlank()) {
            builder.header(CorrelationIdFilter.TRACE_ID_HEADER, traceId);
        }
        return builder.body(body);
    }

    private static boolean isNotFoundMessage(String msg) {
        String lower = msg.toLowerCase();
        return lower.startsWith("not found")
                || lower.startsWith("signer not found")
                || lower.startsWith("key not found")
                || lower.startsWith("user not found")
                || lower.startsWith("provider not found")
                || lower.startsWith("device not found");
    }

    private static String safePath(HttpServletRequest request) {
        return request != null && request.getRequestURI() != null ? request.getRequestURI() : "unknown";
    }
}

