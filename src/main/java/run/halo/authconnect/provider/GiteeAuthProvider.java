package run.halo.authconnect.provider;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Mono;
import run.halo.authconnect.config.OutboundClient;
import run.halo.authconnect.config.ProviderConfig;

/**
 * Gitee OAuth2 provider.
 *
 * <p>Gitee user info does not provide a verifiable email status, so the email is intentionally not imported.
 */
@Component
public class GiteeAuthProvider extends AbstractOAuth2Provider {

    public static final String ID = "gitee";

    static final String DEFAULT_CALLBACK_PATH = "/login/oauth2/code/gitee";

    static final String DEFAULT_SCOPE = "user_info";

    private static final String AUTHORIZE_ENDPOINT = "https://gitee.com/oauth/authorize";

    private static final String TOKEN_ENDPOINT = "https://gitee.com/oauth/token";

    private static final String USER_ENDPOINT = "https://gitee.com/api/v5/user";

    private static final String USER_AGENT = "auth-connect-halo-plugin";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String displayName() {
        return "Gitee";
    }

    @Override
    public String defaultCallbackPath() {
        return DEFAULT_CALLBACK_PATH;
    }

    @Override
    public Mono<String> buildAuthorizationUrl(AuthorizeContext context) {
        var config = context.config();
        var scope = StringUtils.hasText(config.scope()) ? config.scope() : DEFAULT_SCOPE;
        var url = urlWithParams(
                AUTHORIZE_ENDPOINT,
                Map.of(
                        "response_type", "code",
                        "client_id", config.clientId(),
                        "redirect_uri", context.redirectUri(),
                        "scope", scope,
                        "state", context.state()));
        return Mono.just(url);
    }

    @Override
    public Mono<ThirdPartyIdentity> exchangeCode(TokenExchangeContext context) {
        ProviderConfig config = context.config();
        OutboundClient outbound = context.outbound();
        var form = form();
        form.add("grant_type", "authorization_code");
        form.add("client_id", config.clientId());
        form.add("client_secret", config.clientSecret());
        form.add("code", context.code());
        form.add("redirect_uri", context.redirectUri());
        return postForm(
                        outbound,
                        TOKEN_ENDPOINT,
                        form,
                        headers -> headers.set(HttpHeaders.USER_AGENT, USER_AGENT),
                        "Gitee token exchange")
                .flatMap(body -> {
                    var token = parseAccessToken(body);
                    return fetchUser(outbound, token);
                });
    }

    private String parseAccessToken(String body) {
        var trimmed = body == null ? "" : body.trim();
        String accessToken;
        Object error = null;
        if (trimmed.startsWith("{")) {
            var token = parseJson(trimmed, GiteeTokenResponse.class, "Gitee token exchange");
            accessToken = token.getAccessToken();
            error = token.getError();
        } else {
            var values = parseForm(trimmed);
            accessToken = values.get("access_token");
            error = values.get("error");
        }
        if (error != null || !StringUtils.hasText(accessToken)) {
            throw new ProviderRequestException("Gitee token exchange was rejected");
        }
        return accessToken.trim();
    }

    private Mono<ThirdPartyIdentity> fetchUser(OutboundClient outbound, String accessToken) {
        var url = urlWithParams(USER_ENDPOINT, Map.of("access_token", accessToken));
        return get(outbound, url, headers -> headers.set(HttpHeaders.USER_AGENT, USER_AGENT), "Gitee user query")
                .flatMap(body -> {
                    var user = parseJson(body, GiteeUser.class, "Gitee user query");
                    if (user.getId() == null) {
                        return Mono.error(new ProviderRequestException("Gitee user response is missing id"));
                    }
                    var login = trimToNull(user.getLogin());
                    var nickname =
                            StringUtils.hasText(user.getName()) ? user.getName().trim() : login;
                    Map<String, Object> raw = new LinkedHashMap<>();
                    raw.put("id", String.valueOf(user.getId()));
                    putIfPresent(raw, "login", login);
                    putIfPresent(raw, "name", trimToNull(user.getName()));
                    putIfPresent(raw, "avatar_url", trimToNull(user.getAvatarUrl()));
                    putIfPresent(raw, "html_url", trimToNull(user.getHtmlUrl()));
                    var identity = new ThirdPartyIdentity(
                            ID,
                            String.valueOf(user.getId()),
                            login,
                            nickname,
                            trimToNull(user.getAvatarUrl()),
                            null,
                            false,
                            raw);
                    return Mono.just(identity);
                });
    }

    private static void putIfPresent(Map<String, Object> target, String key, String value) {
        if (StringUtils.hasText(value)) {
            target.put(key, value);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class GiteeTokenResponse {
        @JsonProperty("access_token")
        private String accessToken;

        @JsonProperty("token_type")
        private String tokenType;

        private String scope;

        private Object error;

        @JsonProperty("error_description")
        private String errorDescription;

        public String getAccessToken() {
            return accessToken;
        }

        public Object getError() {
            return error;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class GiteeUser {
        private Long id;
        private String login;
        private String name;

        @JsonProperty("avatar_url")
        private String avatarUrl;

        @JsonProperty("html_url")
        private String htmlUrl;

        public Long getId() {
            return id;
        }

        public String getLogin() {
            return login;
        }

        public String getName() {
            return name;
        }

        public String getAvatarUrl() {
            return avatarUrl;
        }

        public String getHtmlUrl() {
            return htmlUrl;
        }
    }
}
