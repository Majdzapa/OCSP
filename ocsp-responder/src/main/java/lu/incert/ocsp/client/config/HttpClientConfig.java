package lu.incert.ocsp.client.config;

import io.micrometer.observation.ObservationRegistry;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import lombok.RequiredArgsConstructor;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

@Configuration
@RequiredArgsConstructor
public class HttpClientConfig {

    private final OcspClientProperties properties;

    public RestClient.Builder restClientBuilder() {
        return restClientBuilder(ObservationRegistry.NOOP);
    }

    @Bean
    public RestClient.Builder restClientBuilder(
            @Autowired(required = false) ObservationRegistry observationRegistry) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        if (properties.getConnectTimeout() != null) {
            factory.setConnectTimeout(properties.getConnectTimeout());
        }
        if (properties.getReadTimeout() != null) {
            factory.setReadTimeout(properties.getReadTimeout());
        }
        RestClient.Builder builder = RestClient.builder()
                .requestFactory(factory)
                .requestInterceptor((request, body, execution) -> {
                    String correlationId = MDC.get("correlationId");
                    if (correlationId != null && !correlationId.isBlank()
                            && !request.getHeaders().containsHeader("X-Correlation-Id")) {
                        request.getHeaders().set("X-Correlation-Id", correlationId);
                    }
                    if (!request.getHeaders().containsHeader("traceparent")) {
                        W3CTraceContextPropagator.getInstance().inject(
                                Context.current(),
                                request.getHeaders(),
                                (headers, key, value) -> {
                                    if (headers != null && key != null && value != null) {
                                        headers.set(key, value);
                                    }
                                });
                    }
                    return execution.execute(request, body);
                });
        if (observationRegistry != null) {
            builder.observationRegistry(observationRegistry);
        }
        return builder;
    }
}
