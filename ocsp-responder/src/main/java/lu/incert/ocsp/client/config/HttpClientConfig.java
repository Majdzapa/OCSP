package lu.incert.ocsp.client.config;

import io.micrometer.observation.ObservationRegistry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.propagation.ContextPropagators;
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.export.BatchSpanProcessor;
import lombok.RequiredArgsConstructor;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import java.time.Duration;

@Configuration
@RequiredArgsConstructor
public class HttpClientConfig {

    private final OcspClientProperties properties;

    @Value("${management.opentelemetry.tracing.export.otlp.endpoint:http://localhost:4318/v1/traces}")
    private String otlpTracesEndpoint;

    @Value("${management.tracing.export.otlp.enabled:true}")
    private boolean otlpTracesEnabled;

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
                    W3CTraceContextPropagator.getInstance().inject(
                            Context.current(),
                            request.getHeaders(),
                            (headers, key, value) -> {
                                if (headers != null && key != null && value != null) {
                                    headers.set(key, value);
                                }
                            });
                    return execution.execute(request, body);
                });
        if (observationRegistry != null) {
            builder.observationRegistry(observationRegistry);
        }
        return builder;
    }

    @Bean(destroyMethod = "close")
    public SdkTracerProvider ocspClientSdkTracerProvider() {
        Resource clientResource = Resource.getDefault().merge(
                Resource.create(Attributes.of(
                        AttributeKey.stringKey("service.name"), "ocsp-client",
                        AttributeKey.stringKey("service.namespace"), "incert-ocsp"
                ))
        );
        var providerBuilder = SdkTracerProvider.builder()
                .setResource(clientResource);
        if (otlpTracesEnabled && otlpTracesEndpoint != null && !otlpTracesEndpoint.isBlank()) {
            OtlpHttpSpanExporter exporter = OtlpHttpSpanExporter.builder()
                    .setEndpoint(otlpTracesEndpoint.trim())
                    .setTimeout(Duration.ofSeconds(5))
                    .build();
            providerBuilder.addSpanProcessor(
                    BatchSpanProcessor.builder(exporter)
                            .setScheduleDelay(Duration.ofMillis(250))
                            .build()
            );
        }
        return providerBuilder.build();
    }

    @Bean
    public Tracer ocspClientOtelTracer(SdkTracerProvider ocspClientSdkTracerProvider) {
        OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
                .setTracerProvider(ocspClientSdkTracerProvider)
                .setPropagators(ContextPropagators.create(W3CTraceContextPropagator.getInstance()))
                .build();
        return sdk.getTracer("lu.incert.ocsp.client", "3.0.0");
    }
}
