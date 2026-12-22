package run.halo.authconnect.config;

import io.netty.channel.ChannelOption;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;
import reactor.netty.transport.ProxyProvider;

/**
 * Creates outbound WebClient instances from plugin network settings. Instances are cached by the effective network
 * configuration and rebuilt when settings change.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OutboundClientFactory {

    private static final int MAX_IN_MEMORY_BYTES = 512 * 1024;

    private final AuthConnectSettings settings;

    private final AtomicReference<CachedClient> cache = new AtomicReference<>();

    public Mono<OutboundClient> get() {
        return settings.networkConfig().map(config -> {
            var cached = cache.get();
            if (cached != null && cached.config().equals(config)) {
                return cached.client();
            }
            var client = build(config);
            cache.set(new CachedClient(config, client));
            return client;
        });
    }

    public void clear() {
        cache.set(null);
    }

    OutboundClient build(NetworkConfig config) {
        var httpClient = HttpClient.create()
                .httpResponseDecoder(spec -> spec.maxHeaderSize(config.maxResponseHeaderBytes()))
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, config.connectTimeoutMs())
                .responseTimeout(Duration.ofMillis(config.responseTimeoutMs()));

        if (config.proxyEnabled()) {
            httpClient = httpClient.proxy(typeSpec -> {
                var builder = typeSpec.type(ProxyProvider.Proxy.HTTP)
                        .host(config.proxyHost())
                        .port(config.proxyPort());
                if (StringUtils.hasText(config.proxyUsername())) {
                    var password = config.proxyPassword() == null ? "" : config.proxyPassword();
                    builder.username(config.proxyUsername()).password(ignored -> password);
                }
            });
        }

        var webClient = WebClient.builder()
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .codecs(configurer -> configurer.defaultCodecs().maxInMemorySize(MAX_IN_MEMORY_BYTES))
                .build();
        return new OutboundClient(webClient, Duration.ofMillis(config.responseTimeoutMs()));
    }

    private record CachedClient(NetworkConfig config, OutboundClient client) {}
}
