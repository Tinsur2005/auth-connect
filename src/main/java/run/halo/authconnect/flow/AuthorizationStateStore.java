package run.halo.authconnect.flow;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebSession;
import reactor.core.publisher.Mono;
import run.halo.authconnect.flow.PendingAuthorization.Intent;

/**
 * Stores OAuth2 pending authorizations in the WebSession. State values are random, single use and expire after a short
 * TTL.
 */
@Component
public class AuthorizationStateStore {

    static final String SESSION_ATTRIBUTE = "run.halo.authconnect.pendingAuthorizations";

    static final Duration STATE_TTL = Duration.ofMinutes(10);

    static final int MAX_PENDING_PER_SESSION = 5;

    private final SecureRandom secureRandom = new SecureRandom();

    private final Clock clock;

    public AuthorizationStateStore() {
        this(Clock.systemUTC());
    }

    AuthorizationStateStore(Clock clock) {
        this.clock = clock;
    }

    public Mono<PendingAuthorization> save(
            ServerWebExchange exchange,
            String providerId,
            String redirectUri,
            String callbackPath,
            Intent intent,
            String initiator) {
        var now = Instant.now(clock);
        var state = newStateValue();
        var pending = new PendingAuthorization(state, providerId, redirectUri, callbackPath, intent, initiator, now);
        return exchange.getSession()
                .doOnNext(session -> {
                    Map<String, PendingAuthorization> pendingMap = new LinkedHashMap<>(read(session));
                    prune(pendingMap, now);
                    while (pendingMap.size() >= MAX_PENDING_PER_SESSION) {
                        pendingMap.entrySet().stream()
                                .min(Map.Entry.comparingByValue(
                                        (a, b) -> a.createdAt().compareTo(b.createdAt())))
                                .map(Map.Entry::getKey)
                                .ifPresent(pendingMap::remove);
                    }
                    pendingMap.put(state, pending);
                    session.getAttributes().put(SESSION_ATTRIBUTE, pendingMap);
                })
                .thenReturn(pending);
    }

    public Mono<PendingAuthorization> consume(ServerWebExchange exchange, String state) {
        if (!StringUtils.hasText(state)) {
            return Mono.error(new AuthFlowException(AuthErrorCode.STATE_INVALID));
        }
        return exchange.getSession().flatMap(session -> {
            var now = Instant.now(clock);
            Map<String, PendingAuthorization> pendingMap = new LinkedHashMap<>(read(session));
            var pending = pendingMap.remove(state);
            prune(pendingMap, now);
            session.getAttributes().put(SESSION_ATTRIBUTE, pendingMap);
            if (pending == null) {
                return Mono.error(new AuthFlowException(AuthErrorCode.STATE_INVALID));
            }
            if (pending.createdAt().plus(STATE_TTL).isBefore(now)) {
                return Mono.error(new AuthFlowException(AuthErrorCode.STATE_EXPIRED));
            }
            return Mono.just(pending);
        });
    }

    /**
     * Finds the provider of an in-flight authorization whose original callback path matches the current request path.
     * This keeps already started flows working after the callback address configuration changes.
     */
    public Mono<Optional<String>> findProviderByCallbackPath(ServerWebExchange exchange, String callbackPath) {
        return exchange.getSession().map(session -> {
            var now = Instant.now(clock);
            return read(session).values().stream()
                    .filter(pending -> pending.callbackPath().equals(callbackPath))
                    .filter(pending -> !pending.createdAt().plus(STATE_TTL).isBefore(now))
                    .max((a, b) -> a.createdAt().compareTo(b.createdAt()))
                    .map(PendingAuthorization::providerId);
        });
    }

    private String newStateValue() {
        var bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void prune(Map<String, PendingAuthorization> pendingMap, Instant now) {
        pendingMap
                .entrySet()
                .removeIf(entry -> entry.getValue().createdAt().plus(STATE_TTL).isBefore(now));
    }

    private static Map<String, PendingAuthorization> read(WebSession session) {
        Object value = session.getAttributes().get(SESSION_ATTRIBUTE);
        if (!(value instanceof Map<?, ?> raw)) {
            return Map.of();
        }
        Map<String, PendingAuthorization> result = new LinkedHashMap<>();
        raw.forEach((key, item) -> {
            if (key instanceof String state && item instanceof PendingAuthorization pending) {
                result.put(state, pending);
            }
        });
        return result;
    }
}
