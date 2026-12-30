package run.halo.authconnect.passkey;

import static run.halo.app.extension.ExtensionUtil.defaultSort;
import static run.halo.app.extension.ExtensionUtil.notDeleting;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import run.halo.app.extension.ListOptions;
import run.halo.app.extension.Metadata;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.app.extension.index.query.Queries;

/** Persists passkey credentials as a plugin owned Halo extension. */
@Component
@RequiredArgsConstructor
public class PasskeyCredentialRepository {

    public static final int MAX_PASSKEYS_PER_USER = 10;

    private final ReactiveExtensionClient client;

    public Mono<PasskeyCredential> findByCredentialId(String credentialId) {
        if (!StringUtils.hasText(credentialId)) {
            return Mono.empty();
        }
        var options = ListOptions.builder()
                .andQuery(Queries.equal("spec.credentialId", credentialId))
                .andQuery(notDeleting())
                .build();
        return client.listAll(PasskeyCredential.class, options, defaultSort()).next();
    }

    public Flux<PasskeyCredential> listByUsername(String username) {
        if (!StringUtils.hasText(username)) {
            return Flux.empty();
        }
        var options = ListOptions.builder()
                .andQuery(Queries.equal("spec.username", username))
                .andQuery(notDeleting())
                .build();
        return client.listAll(PasskeyCredential.class, options, defaultSort());
    }

    public Mono<PasskeyCredential> fetchByName(String name) {
        if (!StringUtils.hasText(name)) {
            return Mono.empty();
        }
        return client.fetch(PasskeyCredential.class, name).filter(c -> {
            var metadata = c.getMetadata();
            return metadata == null || metadata.getDeletionTimestamp() == null;
        });
    }

    public Mono<PasskeyCredential> create(
            String username,
            String credentialId,
            String attestationObject,
            long signCount,
            String name,
            String transports,
            String aaguid) {
        var credential = new PasskeyCredential();
        var metadata = new Metadata();
        metadata.setName(resourceName(credentialId));
        credential.setMetadata(metadata);

        var now = Instant.now();
        var spec = new PasskeyCredential.PasskeyCredentialSpec();
        spec.setUsername(username);
        spec.setCredentialId(credentialId);
        spec.setAttestationObject(attestationObject);
        spec.setSignCount(signCount);
        spec.setName(name);
        spec.setTransports(transports);
        spec.setAaguid(aaguid);
        spec.setCreatedAt(now);
        spec.setUpdatedAt(now);
        credential.setSpec(spec);
        return client.create(credential);
    }

    public Mono<PasskeyCredential> rename(PasskeyCredential credential, String newName) {
        credential.getSpec().setName(newName);
        credential.getSpec().setUpdatedAt(Instant.now());
        return client.update(credential);
    }

    public Mono<PasskeyCredential> markUsed(PasskeyCredential credential, long signCount) {
        var now = Instant.now();
        var spec = credential.getSpec();
        spec.setSignCount(Math.max(spec.getSignCount(), signCount));
        spec.setLastUsedAt(now);
        spec.setUpdatedAt(now);
        return client.update(credential);
    }

    public Mono<Void> delete(PasskeyCredential credential) {
        return client.delete(credential).then();
    }

    private static String resourceName(String credentialId) {
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                    .digest(("passkey\0" + credentialId).getBytes(StandardCharsets.UTF_8));
            return "pk-" + HexFormat.of().formatHex(digest, 0, 20);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
