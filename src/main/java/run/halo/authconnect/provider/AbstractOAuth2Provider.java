package run.halo.authconnect.provider;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.util.StringUtils;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;
import run.halo.authconnect.config.OutboundClient;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/** Reusable HTTP and parsing helpers shared by standard OAuth2 providers. */
public abstract class AbstractOAuth2Provider implements ThirdPartyAuthProvider {

    protected static final JsonMapper MAPPER = JsonMapper.shared();

    private static final Duration EXTRA_TIMEOUT = Duration.ofSeconds(2);

    protected static String urlWithParams(String base, Map<String, String> params) {
        var builder = UriComponentsBuilder.fromUriString(base);
        params.forEach((name, value) -> {
            if (value != null) {
                builder.queryParam(name, value);
            }
        });
        return builder.build().encode().toUriString();
    }

    protected Mono<String> postForm(
            OutboundClient outbound,
            String url,
            MultiValueMap<String, String> form,
            Consumer<HttpHeaders> headersCustomizer,
            String stage) {
        WebClient.RequestBodySpec spec = outbound.webClient()
                .post()
                .uri(URI.create(url))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON);
        if (headersCustomizer != null) {
            spec = spec.headers(headersCustomizer);
        }
        return spec.body(BodyInserters.fromFormData(form))
                .exchangeToMono(response -> toBody(response, stage))
                .timeout(outbound.timeout().plus(EXTRA_TIMEOUT));
    }

    protected Mono<String> get(
            OutboundClient outbound, String url, Consumer<HttpHeaders> headersCustomizer, String stage) {
        WebClient.RequestHeadersSpec<?> spec =
                outbound.webClient().get().uri(URI.create(url)).accept(MediaType.APPLICATION_JSON);
        if (headersCustomizer != null) {
            spec = spec.headers(headersCustomizer);
        }
        return spec.exchangeToMono(response -> toBody(response, stage))
                .timeout(outbound.timeout().plus(EXTRA_TIMEOUT));
    }

    private static Mono<String> toBody(ClientResponse response, String stage) {
        if (response.statusCode().is2xxSuccessful()) {
            return response.bodyToMono(String.class).defaultIfEmpty("");
        }
        var status = response.statusCode().value();
        return response.bodyToMono(String.class)
                .onErrorResume(e -> Mono.empty())
                .then(Mono.error(new ProviderRequestException(stage + " failed with HTTP " + status)));
    }

    protected static <T> T parseJson(String body, Class<T> type, String stage) {
        try {
            return MAPPER.readValue(body, type);
        } catch (JacksonException e) {
            throw new ProviderRequestException(stage + " returned an unreadable response", e);
        }
    }

    protected static Map<String, String> parseForm(String body) {
        Map<String, String> result = new LinkedHashMap<>();
        if (!StringUtils.hasText(body)) {
            return result;
        }
        for (var pair : body.trim().split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            var index = pair.indexOf('=');
            var key = index >= 0 ? pair.substring(0, index) : pair;
            var value = index >= 0 ? pair.substring(index + 1) : "";
            result.put(
                    URLDecoder.decode(key, StandardCharsets.UTF_8), URLDecoder.decode(value, StandardCharsets.UTF_8));
        }
        return result;
    }

    protected static MultiValueMap<String, String> form() {
        return new LinkedMultiValueMap<>();
    }

    protected static String trimToNull(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        return value.trim();
    }
}
