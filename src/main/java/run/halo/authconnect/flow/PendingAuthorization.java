package run.halo.authconnect.flow;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;

/** Pending authorization saved in the user session, keyed by the OAuth2 state value. */
public record PendingAuthorization(
        String state,
        String providerId,
        String redirectUri,
        String callbackPath,
        Intent intent,
        String initiator,
        Instant createdAt)
        implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    public enum Intent {
        LOGIN,
        BIND
    }
}
