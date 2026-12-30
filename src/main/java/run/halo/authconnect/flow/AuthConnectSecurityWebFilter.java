package run.halo.authconnect.flow;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.concurrent.TimeoutException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.server.context.ServerSecurityContextRepository;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import run.halo.app.security.AuthenticationSecurityWebFilter;
import run.halo.app.security.LoginHandlerEnhancer;
import run.halo.app.security.authentication.oauth2.HaloOAuth2AuthenticationToken;
import run.halo.authconnect.config.AuthConnectConfigException;
import run.halo.authconnect.config.AuthConnectSettings;
import run.halo.authconnect.config.OutboundClientFactory;
import run.halo.authconnect.config.ProviderNotConfiguredException;
import run.halo.authconnect.flow.PendingAuthorization.Intent;
import run.halo.authconnect.provider.AuthorizeContext;
import run.halo.authconnect.provider.ProviderRegistry;
import run.halo.authconnect.provider.ProviderRequestException;
import run.halo.authconnect.provider.ThirdPartyAuthProvider;
import run.halo.authconnect.provider.ThirdPartyIdentity;
import run.halo.authconnect.provider.TokenExchangeContext;

/**
 * Handles authorization start and callback for all providers.
 *
 * <p>This filter is registered in the authentication slot of Halo's security chain so that the core
 * {@code MapOAuth2AuthenticationFilter} around it can capture the pre-authentication user (binding flow) or map an
 * OAuth2 token to an existing user / first-login registration flow.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AuthConnectSecurityWebFilter implements AuthenticationSecurityWebFilter {

    public static final String START_PREFIX = "/oauth/authorization/";

    private static final String PARAM_STATE = "state";

    private static final String PARAM_CODE = "code";

    private static final String PARAM_ERROR = "error";

    private static final String PARAM_INTENT = "intent";

    private static final String INTENT_LOGIN = "login";

    private static final String INTENT_BIND = "bind";

    private static final URI USER_CENTER_URI = URI.create("/uc");

    /**
     * Redirect to the user center root after binding instead of a deep link like
     * {@code /uc/profile?tab=authentication}. Themes may override the user center UI and only serve their custom routes
     * at the root, in which case deep links can fall through to a 404 page.
     */
    private static final URI BIND_SUCCESS_URI = URI.create("/uc");

    private static final URI LOGIN_OAUTH2_SELECT_URI = URI.create("/login?oauth2_select");

    private static final int START_LIMIT_PER_MINUTE = 20;

    private static final int CALLBACK_LIMIT_PER_MINUTE = 30;

    private final ProviderRegistry providers;

    private final AuthConnectSettings settings;

    private final AuthorizationStateStore stateStore;

    private final CallbackUrlResolver callbackUrlResolver;

    private final CallbackRouteRegistry routeRegistry;

    private final AuthProviderStateService providerStateService;

    private final OutboundClientFactory outboundClientFactory;

    private final UserConnectionLookup userConnectionLookup;

    private final AuthConnectRateLimiter rateLimiter;

    private final AuthPageRenderer pageRenderer;

    private final ServerSecurityContextRepository securityContextRepository;

    private final ReactiveUserDetailsService userDetailsService;

    private final LoginHandlerEnhancer loginHandlerEnhancer;

    private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        var request = exchange.getRequest();
        if (!HttpMethod.GET.equals(request.getMethod())) {
            return chain.filter(exchange);
        }
        var path = request.getPath().pathWithinApplication().value();
        if (path.startsWith(START_PREFIX)) {
            return handleStart(exchange, path.substring(START_PREFIX.length()));
        }
        return routeRegistry.match(path).flatMap(entryOptional -> {
            if (entryOptional.isPresent()) {
                var entry = entryOptional.get();
                if (!entry.valid() || entry.providerId() == null) {
                    return pageRenderer.renderError(exchange, AuthErrorCode.CALLBACK_INVALID, false);
                }
                return handleCallback(exchange, entry.providerId(), path);
            }
            return stateStore.findProviderByCallbackPath(exchange, path).flatMap(providerOptional -> {
                if (providerOptional.isPresent()) {
                    return handleCallback(exchange, providerOptional.get(), path);
                }
                return chain.filter(exchange);
            });
        });
    }

    private Mono<Void> handleStart(ServerWebExchange exchange, String providerId) {
        if (!rateLimiter.tryAcquire("start:" + clientKey(exchange), START_LIMIT_PER_MINUTE)) {
            return pageRenderer.renderError(exchange, AuthErrorCode.RATE_LIMITED, false);
        }
        var providerOptional = providers.find(providerId);
        if (providerOptional.isEmpty()) {
            return pageRenderer.renderError(exchange, AuthErrorCode.UNKNOWN_PROVIDER, false);
        }
        var provider = providerOptional.get();
        var intentParam = exchange.getRequest().getQueryParams().getFirst(PARAM_INTENT);
        if (StringUtils.hasText(intentParam)
                && !INTENT_LOGIN.equalsIgnoreCase(intentParam)
                && !INTENT_BIND.equalsIgnoreCase(intentParam)) {
            return pageRenderer.renderError(exchange, AuthErrorCode.INVALID_REQUEST, false);
        }

        return currentAuthentication(exchange).flatMap(authOptional -> {
            // Halo appends redirect_uri to bindingUrl, so bindingUrl must stay query-free and the
            // intent is derived from the current authentication state when no explicit intent is given.
            var explicitIntent = !StringUtils.hasText(intentParam)
                    ? null
                    : (INTENT_BIND.equalsIgnoreCase(intentParam) ? Intent.BIND : Intent.LOGIN);
            var intent =
                    explicitIntent != null ? explicitIntent : (authOptional.isPresent() ? Intent.BIND : Intent.LOGIN);
            if (intent == Intent.BIND) {
                if (authOptional.isEmpty()) {
                    return redirectToLoginForBinding(exchange);
                }
                return proceedStart(
                        exchange, provider, intent, authOptional.get().getName());
            }
            if (authOptional.isPresent()) {
                return pageRenderer.renderError(exchange, AuthErrorCode.LOGIN_WHILE_AUTHENTICATED, true);
            }
            return proceedStart(exchange, provider, intent, null);
        });
    }

    private Mono<Void> proceedStart(
            ServerWebExchange exchange, ThirdPartyAuthProvider provider, Intent intent, String initiator) {
        var bind = intent == Intent.BIND;
        return providerStateService
                .isEnabled(provider.id())
                .flatMap(enabled -> {
                    if (!enabled) {
                        log.info("Provider [{}] is not enabled in auth provider settings", provider.id());
                        return pageRenderer.renderError(exchange, AuthErrorCode.PROVIDER_DISABLED, bind);
                    }
                    return settings.providerConfig(provider.id()).flatMap(config -> {
                        CallbackUrlResolver.ResolvedCallback callback =
                                callbackUrlResolver.resolve(exchange, provider, config.callbackUrl());
                        return routeRegistry.snapshot().flatMap(snapshot -> {
                            if (!snapshot.isValid(provider.id(), callback.path())) {
                                log.warn("Callback route is invalid or conflicted for provider [{}]", provider.id());
                                return pageRenderer.renderError(exchange, AuthErrorCode.CALLBACK_INVALID, bind);
                            }
                            return stateStore
                                    .save(
                                            exchange,
                                            provider.id(),
                                            callback.fullUrl(),
                                            callback.path(),
                                            intent,
                                            initiator)
                                    .flatMap(pending -> provider.buildAuthorizationUrl(
                                            new AuthorizeContext(config, callback.fullUrl(), pending.state())))
                                    .flatMap(url -> redirect(exchange, URI.create(url)));
                        });
                    });
                })
                .onErrorResume(AuthFlowException.class, error -> handleFlowError(exchange, error, bind))
                .onErrorResume(ProviderNotConfiguredException.class, error -> {
                    log.warn("Provider [{}] is not configured: {}", provider.id(), error.getMessage());
                    return pageRenderer.renderError(exchange, AuthErrorCode.NOT_CONFIGURED, bind);
                })
                .onErrorResume(AuthConnectConfigException.class, error -> {
                    log.warn("Provider [{}] configuration error: {}", provider.id(), error.getMessage());
                    return pageRenderer.renderError(exchange, AuthErrorCode.NOT_CONFIGURED, bind);
                })
                .onErrorResume(TimeoutException.class, error -> {
                    log.warn("Provider [{}] authorization start timed out", provider.id());
                    return pageRenderer.renderError(exchange, AuthErrorCode.UPSTREAM_ERROR, bind);
                })
                .onErrorResume(error -> {
                    log.error(
                            "Unexpected error while starting authorization for provider [{}]: {}",
                            provider.id(),
                            error.getClass().getSimpleName());
                    return pageRenderer.renderError(exchange, AuthErrorCode.UPSTREAM_ERROR, bind);
                });
    }

    private Mono<Void> handleCallback(ServerWebExchange exchange, String providerId, String path) {
        if (!rateLimiter.tryAcquire("callback:" + clientKey(exchange), CALLBACK_LIMIT_PER_MINUTE)) {
            return pageRenderer.renderError(exchange, AuthErrorCode.RATE_LIMITED, false);
        }
        var providerOptional = providers.find(providerId);
        if (providerOptional.isEmpty()) {
            return pageRenderer.renderError(exchange, AuthErrorCode.UNKNOWN_PROVIDER, false);
        }
        var provider = providerOptional.get();
        var queryParams = exchange.getRequest().getQueryParams();
        var state = queryParams.getFirst(PARAM_STATE);
        var code = queryParams.getFirst(PARAM_CODE);
        var upstreamError = queryParams.getFirst(PARAM_ERROR);

        return stateStore
                .consume(exchange, state)
                .flatMap(pending -> processCallback(exchange, provider, path, pending, code, upstreamError))
                .onErrorResume(AuthFlowException.class, error -> handleFlowError(exchange, error, false));
    }

    private Mono<Void> processCallback(
            ServerWebExchange exchange,
            ThirdPartyAuthProvider provider,
            String path,
            PendingAuthorization pending,
            String code,
            String upstreamError) {
        var bind = pending.intent() == Intent.BIND;
        if (!provider.id().equals(pending.providerId())
                || !pending.callbackPath().equals(path)) {
            return handleFlowError(
                    exchange,
                    new AuthFlowException(
                            AuthErrorCode.STATE_INVALID, "state does not match provider or callback path"),
                    bind);
        }
        if (StringUtils.hasText(upstreamError)) {
            log.info("Provider [{}] callback returned an error parameter", provider.id());
            return handleFlowError(exchange, new AuthFlowException(AuthErrorCode.UPSTREAM_DENIED), bind);
        }
        if (!StringUtils.hasText(code)) {
            return handleFlowError(
                    exchange, new AuthFlowException(AuthErrorCode.UPSTREAM_ERROR, "missing authorization code"), bind);
        }

        return currentAuthentication(exchange).flatMap(authOptional -> {
            if (bind) {
                if (authOptional.isEmpty()) {
                    return handleFlowError(exchange, new AuthFlowException(AuthErrorCode.BIND_REQUIRES_LOGIN), true);
                }
                var auth = authOptional.get();
                if (pending.initiator() == null || !pending.initiator().equals(auth.getName())) {
                    return handleFlowError(exchange, new AuthFlowException(AuthErrorCode.BIND_USER_MISMATCH), true);
                }
                return executeExchange(exchange, provider, pending, code, auth);
            }
            if (authOptional.isPresent()) {
                return handleFlowError(exchange, new AuthFlowException(AuthErrorCode.LOGIN_WHILE_AUTHENTICATED), true);
            }
            return executeExchange(exchange, provider, pending, code, null);
        });
    }

    private Mono<Void> executeExchange(
            ServerWebExchange exchange,
            ThirdPartyAuthProvider provider,
            PendingAuthorization pending,
            String code,
            Authentication currentAuth) {
        var bind = pending.intent() == Intent.BIND;
        return providerStateService
                .isEnabled(provider.id())
                .flatMap(enabled -> {
                    if (!enabled) {
                        return handleFlowError(exchange, new AuthFlowException(AuthErrorCode.PROVIDER_DISABLED), bind);
                    }
                    return settings.providerConfig(provider.id())
                            .flatMap(config -> outboundClientFactory
                                    .get()
                                    .flatMap(outbound -> provider.exchangeCode(
                                            new TokenExchangeContext(config, pending.redirectUri(), code, outbound))))
                            .flatMap(identity -> {
                                if (bind) {
                                    return completeBinding(exchange, currentAuth, identity);
                                }
                                return completeLogin(exchange, identity);
                            });
                })
                .onErrorResume(AuthFlowException.class, error -> handleFlowError(exchange, error, bind))
                .onErrorResume(ProviderNotConfiguredException.class, error -> {
                    log.warn("Provider [{}] is not configured: {}", provider.id(), error.getMessage());
                    return pageRenderer.renderError(exchange, AuthErrorCode.NOT_CONFIGURED, bind);
                })
                .onErrorResume(AuthConnectConfigException.class, error -> {
                    log.warn("Provider [{}] configuration error: {}", provider.id(), error.getMessage());
                    return pageRenderer.renderError(exchange, AuthErrorCode.NOT_CONFIGURED, bind);
                })
                .onErrorResume(ProviderRequestException.class, error -> {
                    log.warn("Provider [{}] upstream request failed: {}", provider.id(), error.getMessage());
                    return pageRenderer.renderError(exchange, AuthErrorCode.UPSTREAM_ERROR, bind);
                })
                .onErrorResume(TimeoutException.class, error -> {
                    log.warn("Provider [{}] upstream request timed out", provider.id());
                    return pageRenderer.renderError(exchange, AuthErrorCode.UPSTREAM_ERROR, bind);
                })
                .onErrorResume(error -> {
                    log.warn(
                            "Unexpected upstream error for provider [{}]: {}",
                            provider.id(),
                            error.getClass().getSimpleName());
                    return pageRenderer.renderError(exchange, AuthErrorCode.UPSTREAM_ERROR, bind);
                });
    }

    private Mono<Void> completeLogin(ServerWebExchange exchange, ThirdPartyIdentity identity) {
        var token = identity.toAuthenticationToken();
        return userConnectionLookup
                .findByProviderUser(identity.providerId(), identity.subject())
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .flatMap(existingOptional -> {
                    if (existingOptional.isPresent()) {
                        var existing = existingOptional.get();
                        var username = existing.getSpec() == null
                                ? null
                                : existing.getSpec().getUsername();
                        if (!StringUtils.hasText(username)) {
                            log.warn("Bound UserConnection has no username for provider [{}]", identity.providerId());
                            return pageRenderer.renderError(exchange, AuthErrorCode.UPSTREAM_ERROR, false);
                        }
                        return establishSession(exchange, username, token)
                                .then(Mono.defer(() -> redirect(exchange, USER_CENTER_URI)));
                    }
                    // Unbound identity: hand off to Halo core's "continue with OAuth2" selection flow,
                    // which lets the user register a new account or bind an existing local account.
                    return securityContextRepository
                            .save(exchange, new SecurityContextImpl(token))
                            .then(Mono.defer(() -> redirect(exchange, LOGIN_OAUTH2_SELECT_URI)));
                });
    }

    /**
     * Establishes the final Halo authentication in the WebSession, mirroring Halo core's OAuth2AuthenticationSession.
     * This is done here instead of relying on the core mapping filter so that the login state is persisted
     * deterministically before redirecting to the user center.
     */
    private Mono<Void> establishSession(
            ServerWebExchange exchange, String username, OAuth2AuthenticationToken oauth2Token) {
        return userDetailsService
                .findByUsername(username)
                .switchIfEmpty(Mono.error(new IllegalStateException("Halo user not found for OAuth2 connection")))
                .flatMap(userDetails -> {
                    var authentication = HaloOAuth2AuthenticationToken.authenticated(userDetails, oauth2Token);
                    return securityContextRepository
                            .save(exchange, new SecurityContextImpl(authentication))
                            .then(loginHandlerEnhancer.onLoginSuccess(exchange, authentication));
                });
    }

    private Mono<Void> completeBinding(
            ServerWebExchange exchange, Authentication currentAuth, ThirdPartyIdentity identity) {
        var username = currentAuth.getName();
        return userConnectionLookup
                .findByProviderUser(identity.providerId(), identity.subject())
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .flatMap(existingOptional -> {
                    if (existingOptional.isPresent()) {
                        var existing = existingOptional.get();
                        var boundUsername = existing.getSpec() == null
                                ? null
                                : existing.getSpec().getUsername();
                        if (username.equals(boundUsername)) {
                            return pageRenderer.renderMessage(
                                    exchange,
                                    HttpStatus.OK,
                                    "已绑定",
                                    "该第三方账号已经绑定到当前账号，无需重复绑定。",
                                    BIND_SUCCESS_URI.toString(),
                                    "返回个人中心");
                        }
                        log.info("Rejected binding: provider identity is already bound to another user");
                        return pageRenderer.renderError(exchange, AuthErrorCode.BIND_OTHER_ACCOUNT, true);
                    }
                    return userConnectionLookup
                            .hasOtherConnectionForProvider(username, identity.providerId(), identity.subject())
                            .flatMap(hasOther -> {
                                if (Boolean.TRUE.equals(hasOther)) {
                                    log.info(
                                            "Rejected binding: current user already bound another identity of the provider");
                                    return pageRenderer.renderError(
                                            exchange, AuthErrorCode.BIND_SAME_PROVIDER_OTHER, true);
                                }
                                // Bind directly without touching the current session authentication, so the
                                // already logged-in user stays signed in.
                                var token = identity.toAuthenticationToken();
                                return userConnectionLookup
                                        .create(
                                                username,
                                                identity.providerId(),
                                                identity.subject(),
                                                token.getPrincipal().getAttributes())
                                        .onErrorResume(error -> userConnectionLookup
                                                .findByProviderUser(identity.providerId(), identity.subject())
                                                .map(Optional::of)
                                                .defaultIfEmpty(Optional.empty())
                                                .flatMap(reloaded -> {
                                                    if (reloaded.isPresent()
                                                            && username.equals(
                                                                    reloaded.get()
                                                                                            .getSpec()
                                                                                    != null
                                                                            ? reloaded.get()
                                                                                    .getSpec()
                                                                                    .getUsername()
                                                                            : null)) {
                                                        return Mono.just(reloaded.get());
                                                    }
                                                    if (reloaded.isPresent()) {
                                                        return Mono.error(new AuthFlowException(
                                                                AuthErrorCode.BIND_OTHER_ACCOUNT));
                                                    }
                                                    return Mono.error(error);
                                                }))
                                        .then(Mono.defer(() -> redirect(exchange, BIND_SUCCESS_URI)));
                            });
                });
    }

    private Mono<Optional<Authentication>> currentAuthentication(ServerWebExchange exchange) {
        return securityContextRepository
                .load(exchange)
                .mapNotNull(SecurityContext::getAuthentication)
                .filter(auth -> trustResolver.isAuthenticated(auth) && !trustResolver.isAnonymous(auth))
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty());
    }

    private Mono<Void> handleFlowError(ServerWebExchange exchange, AuthFlowException error, boolean backToUserCenter) {
        if (error.getCode() == AuthErrorCode.STATE_EXPIRED) {
            return redirect(exchange, URI.create("/login?error=oauth2-flow-expired"));
        }
        log.warn("Auth flow rejected with code [{}]: {}", error.getCode(), error.getMessage());
        return pageRenderer.renderError(exchange, error.getCode(), backToUserCenter);
    }

    private Mono<Void> redirectToLoginForBinding(ServerWebExchange exchange) {
        var requestUri = exchange.getRequest().getURI();
        var target = requestUri.getRawPath();
        if (StringUtils.hasText(requestUri.getRawQuery())) {
            target = target + "?" + requestUri.getRawQuery();
        }
        var encoded = URLEncoder.encode(target, StandardCharsets.UTF_8).replace("+", "%20");
        return redirect(exchange, URI.create("/login?redirect_uri=" + encoded));
    }

    private Mono<Void> redirect(ServerWebExchange exchange, URI location) {
        var response = exchange.getResponse();
        response.setStatusCode(HttpStatus.FOUND);
        response.getHeaders().setLocation(location);
        // Do not complete the response here. Halo's MapOAuth2AuthenticationFilter runs after this
        // filter and persists the final Halo authentication into the WebSession; committing the
        // response early would drop the session write and leave the user unauthenticated.
        return Mono.empty();
    }

    private static String clientKey(ServerWebExchange exchange) {
        var remoteAddress = exchange.getRequest().getRemoteAddress();
        if (remoteAddress != null && remoteAddress.getAddress() != null) {
            return remoteAddress.getAddress().getHostAddress();
        }
        return "unknown";
    }
}
