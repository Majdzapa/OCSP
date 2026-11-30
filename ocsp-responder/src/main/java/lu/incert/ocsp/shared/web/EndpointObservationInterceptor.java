package lu.incert.ocsp.shared.web;

import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;

/**
 * Spring MVC {@link HandlerInterceptor} that creates a dedicated OpenTelemetry {@link Observation}
 * span for every controller endpoint invocation across all domain modules
 * ({@code responder}, {@code client}, {@code signing}, {@code status}, {@code rabbitmq},
 * {@code auth}, {@code trust}, {@code dashboard}).
 */
@Component
public class EndpointObservationInterceptor implements HandlerInterceptor {

    private static final String ATTR_OBSERVATION = EndpointObservationInterceptor.class.getName() + ".OBSERVATION";
    private static final String ATTR_SCOPE = EndpointObservationInterceptor.class.getName() + ".SCOPE";

    private final ObservationRegistry observationRegistry;

    public EndpointObservationInterceptor() {
        this(ObservationRegistry.NOOP);
    }

    @Autowired
    public EndpointObservationInterceptor(
            @Autowired(required = false) ObservationRegistry observationRegistry) {
        this.observationRegistry = observationRegistry != null ? observationRegistry : ObservationRegistry.NOOP;
    }

    @Override
    public boolean preHandle(
            HttpServletRequest request,
            HttpServletResponse response,
            Object handler) {
        if (!(handler instanceof HandlerMethod hm)) {
            return true;
        }
        String controllerName = hm.getBeanType().getSimpleName();
        String methodName = hm.getMethod().getName();
        String endpointId = controllerName + "." + methodName;
        String moduleName = extractModuleName(hm.getBeanType().getPackageName());
        String httpMethod = request.getMethod() != null ? request.getMethod() : "UNKNOWN";
        Object bestPattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        String route = bestPattern != null ? bestPattern.toString() : request.getRequestURI();

        Observation obs = Observation.createNotStarted("endpoint." + endpointId, observationRegistry)
                .contextualName(httpMethod + " " + route + " (" + endpointId + ")")
                .lowCardinalityKeyValue("ocsp.module", moduleName)
                .lowCardinalityKeyValue("ocsp.controller", controllerName)
                .lowCardinalityKeyValue("ocsp.endpoint", endpointId)
                .lowCardinalityKeyValue("http.method", httpMethod)
                .lowCardinalityKeyValue("http.route", route != null ? route : "unknown");

        String correlationId = MDC.get(CorrelationIdFilter.MDC_CORRELATION_ID_KEY);
        if (correlationId != null && !correlationId.isBlank()) {
            obs.highCardinalityKeyValue("correlation.id", correlationId);
        }

        obs.start();
        Observation.Scope scope = obs.openScope();
        request.setAttribute(ATTR_OBSERVATION, obs);
        request.setAttribute(ATTR_SCOPE, scope);
        return true;
    }

    @Override
    public void afterCompletion(
            HttpServletRequest request,
            HttpServletResponse response,
            Object handler,
            Exception ex) {
        Object scopeAttr = request.getAttribute(ATTR_SCOPE);
        if (scopeAttr instanceof Observation.Scope scope) {
            try {
                scope.close();
            } catch (Exception ignored) {}
        }
        Object obsAttr = request.getAttribute(ATTR_OBSERVATION);
        if (obsAttr instanceof Observation obs) {
            try {
                int status = response != null ? response.getStatus() : 200;
                obs.lowCardinalityKeyValue("http.status_code", String.valueOf(status));
                if (ex != null) {
                    obs.error(ex);
                }
            } finally {
                obs.stop();
            }
        }
    }

    private static String extractModuleName(String packageName) {
        if (packageName == null) {
            return "unknown";
        }
        String prefix = "lu.incert.ocsp.";
        if (packageName.startsWith(prefix)) {
            String rest = packageName.substring(prefix.length());
            int dot = rest.indexOf('.');
            return dot > 0 ? rest.substring(0, dot) : rest;
        }
        return "shared";
    }
}

