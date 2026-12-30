package run.halo.authconnect.flow;

import java.net.URI;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.reactivestreams.Publisher;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.server.context.ServerSecurityContextRepository;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.ServerWebExchangeDecorator;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import run.halo.app.core.extension.UserConnection;
import run.halo.app.security.AfterSecurityWebFilter;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Enriches Halo's auth-provider list response only for the user center "Authentication" page.
 *
 * <p>Halo's personal center "Authentication" page renders only the global {@code AuthProvider} logo/name/description.
 * For providers bound by the current user, this filter replaces the logo and name with the third-party account avatar
 * and nickname recorded in the {@code UserConnection} metadata, for GitHub, Gitee and QQ alike.
 *
 * <p>The response is rewritten for all user-facing pages, including the built-in user center ({@code /uc/**}) and
 * themes that replace the user center with custom routes (for example {@code /authors/{name}?tab=security}). Only
 * console pages ({@code /console/**}), which reuse the same API for system settings, keep the shared provider
 * configuration instead of the current user's bound profile.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ProviderProfileResponseRewriter implements AfterSecurityWebFilter {

    private static final String AUTH_PROVIDERS_PATH = "/apis/api.console.halo.run/v1alpha1/auth-providers";

    private static final String USER_INFO_ANNOTATION = "auth.halo.run/oauth2-user-info";

    private static final JsonMapper MAPPER = JsonMapper.shared();

    private final UserConnectionLookup userConnectionLookup;

    private final ServerSecurityContextRepository securityContextRepository;

    private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        var request = exchange.getRequest();
        if (!HttpMethod.GET.equals(request.getMethod())
                || !AUTH_PROVIDERS_PATH.equals(
                        request.getPath().pathWithinApplication().value())
                || isConsoleReferer(request.getHeaders().getFirst(HttpHeaders.REFERER))) {
            return chain.filter(exchange);
        }
        return securityContextRepository
                .load(exchange)
                .mapNotNull(SecurityContext::getAuthentication)
                .filter(auth -> trustResolver.isAuthenticated(auth) && !trustResolver.isAnonymous(auth))
                .map(Optional::of)
                .defaultIfEmpty(Optional.<Authentication>empty())
                .onErrorReturn(Optional.<Authentication>empty())
                .flatMap(authOptional -> {
                    if (authOptional.isEmpty()) {
                        return chain.filter(exchange);
                    }
                    var username = authOptional.get().getName();
                    return userConnectionLookup
                            .listByUsername(username)
                            .collectList()
                            .map(this::buildProfiles)
                            .onErrorResume(error -> {
                                log.warn(
                                        "Failed to load bound third-party profiles: {}",
                                        error.getClass().getSimpleName());
                                return Mono.just(Map.of());
                            })
                            .flatMap(profiles -> {
                                if (profiles.isEmpty()) {
                                    return chain.filter(exchange);
                                }
                                return chain.filter(new ProfileAwareExchange(exchange, profiles));
                            });
                });
    }

    static boolean isConsoleReferer(String referer) {
        if (!StringUtils.hasText(referer)) {
            return false;
        }
        try {
            var path = URI.create(referer).getPath();
            return path != null && (path.equals("/console") || path.startsWith("/console/"));
        } catch (IllegalArgumentException error) {
            return false;
        }
    }

    private Map<String, BoundProfile> buildProfiles(java.util.List<UserConnection> connections) {
        Map<String, BoundProfile> profiles = new HashMap<>();
        for (var connection : connections) {
            if (connection.getSpec() == null) {
                continue;
            }
            var providerId = connection.getSpec().getRegistrationId();
            if (!StringUtils.hasText(providerId)) {
                continue;
            }
            var metadata = connection.getMetadata();
            var annotations = metadata == null ? null : metadata.getAnnotations();
            var rawInfo = annotations == null ? null : annotations.get(USER_INFO_ANNOTATION);
            if (!StringUtils.hasText(rawInfo)) {
                continue;
            }
            try {
                var attributes = MAPPER.readTree(rawInfo);
                var avatar = text(attributes, "avatar_url");
                if (avatar == null) {
                    avatar = text(attributes, "avatarUrl");
                }
                var nickname = text(attributes, "name");
                if (nickname == null) {
                    nickname = text(attributes, "nickname");
                }
                var account = text(attributes, "login");
                if (account == null) {
                    account = text(attributes, "username");
                }
                if (avatar != null || nickname != null || account != null) {
                    profiles.put(providerId, new BoundProfile(nickname, account, avatar));
                }
            } catch (Exception error) {
                log.debug("Unable to parse bound provider profile for [{}]", providerId);
            }
        }
        return profiles;
    }

    private static String text(JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        var value = node.get(field);
        if (value == null || value.isNull() || !value.isString()) {
            return null;
        }
        var text = value.asString();
        return StringUtils.hasText(text) ? text.trim() : null;
    }

    static byte[] rewrite(byte[] body, Map<String, BoundProfile> profiles) {
        if (body == null || body.length == 0) {
            return body;
        }
        try {
            JsonNode root = MAPPER.readTree(body);
            if (root == null || !root.isArray()) {
                return body;
            }
            boolean changed = false;
            for (JsonNode node : root) {
                if (!(node instanceof ObjectNode object)) {
                    continue;
                }
                var name = text(object, "name");
                var profile = name == null ? null : profiles.get(name);
                if (profile == null || !isBound(object)) {
                    continue;
                }
                var originalDisplayName = text(object, "displayName");
                var displayName = profile.nickname() != null
                        ? profile.nickname()
                        : (profile.account() != null ? profile.account() : originalDisplayName);
                if (displayName != null) {
                    object.put("displayName", displayName);
                }
                if (profile.avatar() != null) {
                    var avatar = profile.avatar();
                    if (avatar.startsWith("http://")) {
                        avatar = "https://" + avatar.substring("http://".length());
                    }
                    object.put("logo", avatar);
                }
                var providerLabel = originalDisplayName != null ? originalDisplayName : name;
                var description = "已绑定 " + providerLabel + (profile.account() != null ? " · " + profile.account() : "");
                object.put("description", description);
                changed = true;
            }
            return changed ? MAPPER.writeValueAsBytes(root) : body;
        } catch (Exception error) {
            return body;
        }
    }

    private static boolean isBound(ObjectNode node) {
        var isBound = node.get("isBound");
        return isBound != null && isBound.isBoolean() && isBound.asBoolean();
    }

    public record BoundProfile(String nickname, String account, String avatar) {}

    private static final class ProfileAwareExchange extends ServerWebExchangeDecorator {

        private final ServerHttpResponse decoratedResponse;

        private ProfileAwareExchange(ServerWebExchange delegate, Map<String, BoundProfile> profiles) {
            super(delegate);
            this.decoratedResponse = new ProfileRewritingResponse(delegate.getResponse(), profiles);
        }

        @Override
        public ServerHttpResponse getResponse() {
            return decoratedResponse;
        }
    }

    private static final class ProfileRewritingResponse extends ServerHttpResponseDecorator {

        private final Map<String, BoundProfile> profiles;

        private ProfileRewritingResponse(ServerHttpResponse delegate, Map<String, BoundProfile> profiles) {
            super(delegate);
            this.profiles = profiles;
        }

        @Override
        public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
            var status = getStatusCode();
            var contentType = getDelegate().getHeaders().getContentType();
            var isJson =
                    contentType != null && contentType.toString().toLowerCase().contains("json");
            if (status == null || !status.is2xxSuccessful() || !isJson) {
                return getDelegate().writeWith(body);
            }
            return DataBufferUtils.join(body).flatMap(dataBuffer -> {
                byte[] original = new byte[dataBuffer.readableByteCount()];
                dataBuffer.read(original);
                DataBufferUtils.release(dataBuffer);
                byte[] rewritten = rewrite(original, profiles);
                HttpHeaders headers = getDelegate().getHeaders();
                headers.setContentLength(rewritten.length);
                return getDelegate()
                        .writeWith(Mono.just(getDelegate().bufferFactory().wrap(rewritten)));
            });
        }
    }
}
