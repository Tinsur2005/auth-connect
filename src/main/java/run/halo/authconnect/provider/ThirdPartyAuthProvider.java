package run.halo.authconnect.provider;

import reactor.core.publisher.Mono;

/**
 * Extension point (SPI) for third-party login providers.
 *
 * <p>Adding a new provider only requires implementing this interface (or extending {@link AbstractOAuth2Provider}),
 * declaring an {@code AuthProvider} resource and adding its settings form. The OAuth2 flow, state validation, session
 * handling and binding logic stay untouched.
 */
public interface ThirdPartyAuthProvider {

    /** Unique provider id, also used as registration id and AuthProvider metadata name. */
    String id();

    /** Display name shown in logs and error pages. */
    String displayName();

    /** Default callback path when users leave callback address blank. */
    String defaultCallbackPath();

    /** Builds the provider authorization URL. */
    Mono<String> buildAuthorizationUrl(AuthorizeContext context);

    /** Exchanges authorization code for an access token and fetches the normalized user identity. */
    Mono<ThirdPartyIdentity> exchangeCode(TokenExchangeContext context);
}
