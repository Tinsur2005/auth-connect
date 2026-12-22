package run.halo.authconnect.flow;

import static run.halo.app.extension.ExtensionUtil.defaultSort;
import static run.halo.app.extension.ExtensionUtil.notDeleting;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import run.halo.app.core.extension.UserConnection;
import run.halo.app.core.extension.UserConnection.UserConnectionSpec;
import run.halo.app.extension.ListOptions;
import run.halo.app.extension.Metadata;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.app.extension.index.query.Queries;
import tools.jackson.databind.json.JsonMapper;

/**
 * Queries and creates Halo UserConnection resources so the plugin can enforce binding conflict rules and bind an
 * already-authenticated user without relying on Halo's internal OAuth2 login flow.
 */
@Component
@RequiredArgsConstructor
public class UserConnectionLookup {

    private static final String OAUTH2_USER_INFO_ANNOTATION = "auth.halo.run/oauth2-user-info";

    private final ReactiveExtensionClient client;

    public Mono<UserConnection> findByProviderUser(String registrationId, String providerUserId) {
        if (!StringUtils.hasText(registrationId) || !StringUtils.hasText(providerUserId)) {
            return Mono.empty();
        }
        var options = ListOptions.builder()
                .andQuery(Queries.equal("spec.registrationId", registrationId))
                .andQuery(Queries.equal("spec.providerUserId", providerUserId))
                .andQuery(notDeleting())
                .build();
        return client.listAll(UserConnection.class, options, defaultSort()).next();
    }

    public Flux<UserConnection> listByUsername(String username) {
        if (!StringUtils.hasText(username)) {
            return Flux.empty();
        }
        var options = ListOptions.builder()
                .andQuery(Queries.equal("spec.username", username))
                .andQuery(notDeleting())
                .build();
        return client.listAll(UserConnection.class, options, defaultSort());
    }

    /** Checks whether the Halo user has bound another identity of the same provider. */
    public Mono<Boolean> hasOtherConnectionForProvider(
            String username, String registrationId, String currentProviderUserId) {
        if (!StringUtils.hasText(username) || !StringUtils.hasText(registrationId)) {
            return Mono.just(false);
        }
        var options = ListOptions.builder()
                .andQuery(Queries.equal("spec.registrationId", registrationId))
                .andQuery(Queries.equal("spec.username", username))
                .andQuery(notDeleting())
                .build();
        return client.listAll(UserConnection.class, options, defaultSort())
                .filter(connection -> connection.getSpec() == null
                        || !StringUtils.hasText(currentProviderUserId)
                        || !currentProviderUserId.equals(connection.getSpec().getProviderUserId()))
                .hasElements();
    }

    /**
     * Creates a UserConnection with the same resource naming convention as Halo's core UserConnectionService:
     * {@code oauth2-} followed by the first 28 bytes of SHA-256(registrationId + '\0' + providerUserId).
     */
    public Mono<UserConnection> create(
            String username, String registrationId, String providerUserId, Map<String, Object> userAttributes) {
        var connection = new UserConnection();
        var metadata = new Metadata();
        metadata.setName(connectionName(registrationId, providerUserId));
        var annotations = new HashMap<String, String>();
        annotations.put(OAUTH2_USER_INFO_ANNOTATION, JsonMapper.shared().writeValueAsString(userAttributes));
        metadata.setAnnotations(annotations);
        connection.setMetadata(metadata);

        var spec = new UserConnectionSpec();
        spec.setRegistrationId(registrationId);
        spec.setProviderUserId(providerUserId);
        spec.setUsername(username);
        spec.setUpdatedAt(Instant.now());
        connection.setSpec(spec);
        return client.create(connection);
    }

    private static String connectionName(String registrationId, String providerUserId) {
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                    .digest((registrationId + '\0' + providerUserId).getBytes(StandardCharsets.UTF_8));
            return "oauth2-" + HexFormat.of().formatHex(digest, 0, 28);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
