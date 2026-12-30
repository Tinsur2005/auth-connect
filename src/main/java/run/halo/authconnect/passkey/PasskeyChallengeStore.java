package run.halo.authconnect.passkey;

import java.io.Serial;
import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/** Stores short lived, single use WebAuthn challenges in the WebSession. */
@Component
@RequiredArgsConstructor
public class PasskeyChallengeStore {

    static final Duration CHALLENGE_TTL = Duration.ofMinutes(5);

    private static final String SESSION_ATTRIBUTE = "run.halo.authconnect.pendingPasskeyChallenge";

    public Mono<PendingPasskeyChallenge> issue(
            ServerWebExchange exchange,
            String type,
            String username,
            String challenge,
            String origin,
            String rpId,
            String credentialName) {
        var pending = new PendingPasskeyChallenge(
                type,
                username,
                challenge,
                origin,
                rpId,
                credentialName,
                Instant.now().plus(CHALLENGE_TTL));
        return exchange.getSession()
                .doOnNext(session -> session.getAttributes().put(SESSION_ATTRIBUTE, pending))
                .thenReturn(pending);
    }

    public Mono<PendingPasskeyChallenge> consume(ServerWebExchange exchange, String expectedType) {
        return exchange.getSession().flatMap(session -> {
            var raw = session.getAttributes().remove(SESSION_ATTRIBUTE);
            if (!(raw instanceof PendingPasskeyChallenge pending)) {
                return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "操作已过期，请重试"));
            }
            if (!expectedType.equals(pending.type())) {
                return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "操作类型不匹配，请重试"));
            }
            if (pending.expiresAt().isBefore(Instant.now())) {
                return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "操作已过期，请重试"));
            }
            if (!StringUtils.hasText(pending.challenge())) {
                return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "操作无效，请重试"));
            }
            return Mono.just(pending);
        });
    }

    public record PendingPasskeyChallenge(
            String type,
            String username,
            String challenge,
            String origin,
            String rpId,
            String credentialName,
            Instant expiresAt)
            implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;
    }
}
