package run.halo.authconnect.passkey;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.web.server.context.ServerSecurityContextRepository;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import run.halo.app.security.AuthenticationSecurityWebFilter;
import run.halo.app.security.LoginHandlerEnhancer;
import run.halo.authconnect.flow.AuthConnectRateLimiter;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Serves passkey login, registration and account management under {@code /login/passkey}. */
@Slf4j
@Component
@RequiredArgsConstructor
public class PasskeyWebFilter implements AuthenticationSecurityWebFilter {

    public static final String BASE_PATH = "/login/passkey";

    private static final String ACCOUNT_PATH = BASE_PATH + "/account";

    private static final int MAX_BODY_BYTES = 64 * 1024;

    private static final int RATE_LIMIT_PER_MINUTE = 30;

    private static final JsonMapper JSON = JsonMapper.shared();

    private final PasskeyService passkeyService;

    private final PasskeyPageRenderer pageRenderer;

    private final ServerSecurityContextRepository securityContextRepository;

    private final ReactiveUserDetailsService userDetailsService;

    private final LoginHandlerEnhancer loginHandlerEnhancer;

    private final AuthConnectRateLimiter rateLimiter;

    private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        var request = exchange.getRequest();
        var path = request.getPath().pathWithinApplication().value();
        if (!path.equals(BASE_PATH) && !path.startsWith(BASE_PATH + "/")) {
            return chain.filter(exchange);
        }
        if (!rateLimiter.tryAcquire("passkey:" + path + ":" + clientKey(exchange), RATE_LIMIT_PER_MINUTE)) {
            if (HttpMethod.GET.equals(request.getMethod())) {
                return pageRenderer.renderUnavailable(exchange, "请求过于频繁，请稍后再试");
            }
            return jsonError(exchange, HttpStatus.TOO_MANY_REQUESTS, "请求过于频繁，请稍后再试");
        }
        if (HttpMethod.GET.equals(request.getMethod())) {
            return handleGet(exchange, path);
        }
        if (HttpMethod.POST.equals(request.getMethod())) {
            return handlePost(exchange, path);
        }
        return jsonError(exchange, HttpStatus.METHOD_NOT_ALLOWED, "不支持的请求方法");
    }

    private Mono<Void> handleGet(ServerWebExchange exchange, String path) {
        return switch (path) {
            case BASE_PATH ->
                currentAuthentication(exchange).flatMap(auth -> {
                    if (auth.isPresent()) {
                        return redirect(exchange, URI.create(ACCOUNT_PATH));
                    }
                    return passkeyService
                            .runtimeConfig(exchange)
                            .then(Mono.defer(() -> pageRenderer.renderLogin(exchange)))
                            .onErrorResume(
                                    PasskeyException.class,
                                    error -> pageRenderer.renderUnavailable(exchange, error.getMessage()));
                });
            case ACCOUNT_PATH ->
                currentAuthentication(exchange).flatMap(auth -> {
                    if (auth.isEmpty()) {
                        var requestUri = exchange.getRequest().getURI();
                        var target = requestUri.getRawPath();
                        if (StringUtils.hasText(requestUri.getRawQuery())) {
                            target = target + "?" + requestUri.getRawQuery();
                        }
                        return redirectToLogin(exchange, target);
                    }
                    var backHref =
                            safeRedirect(exchange.getRequest().getQueryParams().getFirst("redirect_uri"));
                    return pageRenderer.renderAccount(exchange, auth.get().getName(), backHref);
                });
            case BASE_PATH + "/credentials" ->
                requireAuth(exchange)
                        .flatMap(auth -> passkeyService
                                .listCredentials(auth.getName())
                                .map(credentials -> {
                                    var result = new LinkedHashMap<String, Object>();
                                    result.put("credentials", credentials);
                                    result.put("max", PasskeyCredentialRepository.MAX_PASSKEYS_PER_USER);
                                    return result;
                                })
                                .flatMap(result -> json(exchange, HttpStatus.OK, result))
                                .onErrorResume(
                                        PasskeyException.class,
                                        error -> jsonError(exchange, error.getStatus(), error.getMessage())));
            default -> jsonError(exchange, HttpStatus.NOT_FOUND, "页面不存在");
        };
    }

    private Mono<Void> handlePost(ServerWebExchange exchange, String path) {
        var handler =
                switch (path) {
                    case BASE_PATH + "/register/options" -> handleRegisterOptions(exchange);
                    case BASE_PATH + "/register/verify" -> handleRegisterVerify(exchange);
                    case BASE_PATH + "/login/options" -> handleLoginOptions(exchange);
                    case BASE_PATH + "/login/verify" -> handleLoginVerify(exchange);
                    case BASE_PATH + "/credentials/rename" -> handleRename(exchange);
                    case BASE_PATH + "/credentials/delete" -> handleDelete(exchange);
                    default -> Mono.<Void>error(new PasskeyException(HttpStatus.NOT_FOUND, "接口不存在"));
                };
        return handler.onErrorResume(
                        PasskeyException.class, error -> jsonError(exchange, error.getStatus(), error.getMessage()))
                .onErrorResume(error -> {
                    log.error(
                            "Unexpected passkey request error: {}",
                            error.getClass().getSimpleName());
                    return jsonError(exchange, HttpStatus.INTERNAL_SERVER_ERROR, "服务器处理失败，请稍后重试");
                });
    }

    private Mono<Void> handleRegisterOptions(ServerWebExchange exchange) {
        return requireAuth(exchange)
                .flatMap(auth -> readBody(exchange)
                        .map(PasskeyWebFilter::parseBody)
                        .flatMap(body ->
                                passkeyService.registrationOptions(exchange, auth.getName(), text(body, "name")))
                        .flatMap(options -> json(exchange, HttpStatus.OK, options)));
    }

    private Mono<Void> handleRegisterVerify(ServerWebExchange exchange) {
        return requireAuth(exchange)
                .flatMap(auth -> readBody(exchange)
                        .flatMap(body -> passkeyService.verifyRegistration(exchange, auth.getName(), body))
                        .then(json(exchange, HttpStatus.OK, ok())));
    }

    private Mono<Void> handleLoginOptions(ServerWebExchange exchange) {
        return readBody(exchange)
                .map(PasskeyWebFilter::parseBody)
                .flatMap(body -> passkeyService.loginOptions(exchange, text(body, "username")))
                .flatMap(options -> json(exchange, HttpStatus.OK, options));
    }

    private Mono<Void> handleLoginVerify(ServerWebExchange exchange) {
        return currentAuthentication(exchange).flatMap(auth -> {
            if (auth.isPresent()) {
                return jsonError(exchange, HttpStatus.BAD_REQUEST, "当前已登录，无需重复登录");
            }
            return readBody(exchange)
                    .flatMap(body -> passkeyService.verifyLogin(exchange, body))
                    .flatMap(result ->
                            establishSession(exchange, result.username()).thenReturn(result))
                    .flatMap(result -> {
                        var data = ok();
                        data.put("redirect", "/uc");
                        return json(exchange, HttpStatus.OK, data);
                    });
        });
    }

    private Mono<Void> handleRename(ServerWebExchange exchange) {
        return requireAuth(exchange)
                .flatMap(auth -> readBody(exchange)
                        .map(PasskeyWebFilter::parseBody)
                        .flatMap(body -> {
                            var id = text(body, "id");
                            if (!StringUtils.hasText(id)) {
                                return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "缺少通行密钥标识"));
                            }
                            return passkeyService.renameCredential(auth.getName(), id, text(body, "name"));
                        })
                        .then(json(exchange, HttpStatus.OK, ok())));
    }

    private Mono<Void> handleDelete(ServerWebExchange exchange) {
        return requireAuth(exchange)
                .flatMap(auth -> readBody(exchange)
                        .map(PasskeyWebFilter::parseBody)
                        .flatMap(body -> {
                            var id = text(body, "id");
                            if (!StringUtils.hasText(id)) {
                                return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "缺少通行密钥标识"));
                            }
                            return passkeyService.deleteCredential(auth.getName(), id);
                        })
                        .then(json(exchange, HttpStatus.OK, ok())));
    }

    private Mono<Void> establishSession(ServerWebExchange exchange, String username) {
        return userDetailsService
                .findByUsername(username)
                .switchIfEmpty(Mono.error(new PasskeyException(HttpStatus.UNAUTHORIZED, "账号不存在或已被删除")))
                .flatMap(userDetails -> {
                    if (!userDetails.isEnabled()
                            || !userDetails.isAccountNonLocked()
                            || !userDetails.isAccountNonExpired()
                            || !userDetails.isCredentialsNonExpired()) {
                        return Mono.error(new PasskeyException(HttpStatus.FORBIDDEN, "账号状态异常，无法登录"));
                    }
                    var authentication = UsernamePasswordAuthenticationToken.authenticated(
                            userDetails, null, userDetails.getAuthorities());
                    return securityContextRepository
                            .save(exchange, new SecurityContextImpl(authentication))
                            .then(loginHandlerEnhancer.onLoginSuccess(exchange, authentication));
                });
    }

    private Mono<Authentication> requireAuth(ServerWebExchange exchange) {
        return currentAuthentication(exchange)
                .flatMap(auth -> auth.map(Mono::just)
                        .orElseGet(() -> Mono.error(new PasskeyException(HttpStatus.UNAUTHORIZED, "请先登录"))));
    }

    private Mono<Optional<Authentication>> currentAuthentication(ServerWebExchange exchange) {
        return securityContextRepository
                .load(exchange)
                .mapNotNull(SecurityContext::getAuthentication)
                .filter(auth -> trustResolver.isAuthenticated(auth) && !trustResolver.isAnonymous(auth))
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .onErrorReturn(Optional.empty());
    }

    private Mono<String> readBody(ServerWebExchange exchange) {
        var contentLength = exchange.getRequest().getHeaders().getContentLength();
        if (contentLength > MAX_BODY_BYTES) {
            return Mono.error(new PasskeyException(HttpStatus.PAYLOAD_TOO_LARGE, "请求内容过大"));
        }
        return DataBufferUtils.join(exchange.getRequest().getBody())
                .flatMap(buffer -> {
                    try {
                        var length = buffer.readableByteCount();
                        if (length > MAX_BODY_BYTES) {
                            return Mono.error(new PasskeyException(HttpStatus.PAYLOAD_TOO_LARGE, "请求内容过大"));
                        }
                        var bytes = new byte[length];
                        buffer.read(bytes);
                        return Mono.just(new String(bytes, StandardCharsets.UTF_8));
                    } finally {
                        DataBufferUtils.release(buffer);
                    }
                })
                .switchIfEmpty(Mono.just(""));
    }

    private static JsonNode parseBody(String body) {
        if (!StringUtils.hasText(body)) {
            return null;
        }
        try {
            return JSON.readTree(body);
        } catch (Exception error) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "请求参数格式无效");
        }
    }

    private static String text(JsonNode node, String field) {
        if (node == null) {
            return "";
        }
        var value = node.get(field);
        if (value == null || value.isNull() || !value.isString()) {
            return "";
        }
        return value.asString().trim();
    }

    private static String safeRedirect(String raw) {
        if (!StringUtils.hasText(raw)) {
            return "/uc";
        }
        var value = raw.trim();
        if (!value.startsWith("/")
                || value.startsWith("//")
                || value.contains("\\")
                || value.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
            return "/uc";
        }
        return value;
    }

    private Mono<Void> redirectToLogin(ServerWebExchange exchange, String target) {
        var encoded = URLEncoder.encode(target, StandardCharsets.UTF_8).replace("+", "%20");
        return redirect(exchange, URI.create("/login?redirect_uri=" + encoded));
    }

    private Mono<Void> redirect(ServerWebExchange exchange, URI location) {
        var response = exchange.getResponse();
        response.setStatusCode(HttpStatus.FOUND);
        response.getHeaders().setLocation(location);
        response.getHeaders().setCacheControl("no-store");
        return response.setComplete();
    }

    private Mono<Void> json(ServerWebExchange exchange, HttpStatus status, Object body) {
        var response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setCacheControl("no-store");
        try {
            var bytes = JSON.writeValueAsBytes(body);
            return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
        } catch (Exception error) {
            return response.setComplete();
        }
    }

    private Mono<Void> jsonError(ServerWebExchange exchange, HttpStatus status, String message) {
        var body = new LinkedHashMap<String, Object>();
        body.put("ok", false);
        body.put("message", message == null ? "请求失败" : message);
        return json(exchange, status, body);
    }

    private static Map<String, Object> ok() {
        var data = new LinkedHashMap<String, Object>();
        data.put("ok", true);
        return data;
    }

    private static String clientKey(ServerWebExchange exchange) {
        var remoteAddress = exchange.getRequest().getRemoteAddress();
        if (remoteAddress != null && remoteAddress.getAddress() != null) {
            return remoteAddress.getAddress().getHostAddress();
        }
        return "unknown";
    }
}
