package run.halo.authconnect.provider;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Mono;
import run.halo.authconnect.config.OutboundClient;
import run.halo.authconnect.config.ProviderConfig;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;

/** GitHub OAuth App provider. */
@Component
public class GithubAuthProvider extends AbstractOAuth2Provider {

    public static final String ID = "github";

    static final String DEFAULT_CALLBACK_PATH = "/login/oauth2/code/github";

    static final String DEFAULT_SCOPE = "read:user user:email";

    private static final String AUTHORIZE_ENDPOINT = "https://github.com/login/oauth/authorize";

    private static final String TOKEN_ENDPOINT = "https://github.com/login/oauth/access_token";

    private static final String USER_ENDPOINT = "https://api.github.com/user";

    private static final String EMAILS_ENDPOINT = "https://api.github.com/user/emails";

    private static final String USER_AGENT = "auth-connect-halo-plugin";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String displayName() {
        return "GitHub";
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
        form.add("client_id", config.clientId());
        form.add("client_secret", config.clientSecret());
        form.add("code", context.code());
        form.add("redirect_uri", context.redirectUri());
        return postForm(outbound, TOKEN_ENDPOINT, form, GithubAuthProvider::baseHeaders, "GitHub token exchange")
                .flatMap(body -> {
                    var accessToken = parseAccessToken(body);
                    return fetchUser(outbound, accessToken);
                });
    }

    private String parseAccessToken(String body) {
        String accessToken = null;
        String error = null;
        var trimmed = body == null ? "" : body.trim();
        if (trimmed.startsWith("{")) {
            var token = parseJson(trimmed, GithubTokenResponse.class, "GitHub token exchange");
            accessToken = token.getAccessToken();
            error = token.getError();
        } else {
            var values = parseForm(trimmed);
            accessToken = values.get("access_token");
            error = values.get("error");
        }
        if (StringUtils.hasText(error) || !StringUtils.hasText(accessToken)) {
            throw new ProviderRequestException("GitHub token exchange was rejected");
        }
        return accessToken.trim();
    }

    private Mono<ThirdPartyIdentity> fetchUser(OutboundClient outbound, String accessToken) {
        return get(outbound, USER_ENDPOINT, headers -> authorizedHeaders(headers, accessToken), "GitHub user query")
                .flatMap(body -> {
                    var user = parseJson(body, GithubUser.class, "GitHub user query");
                    if (user.getId() == null) {
                        return Mono.error(new ProviderRequestException("GitHub user response is missing id"));
                    }
                    var login = trimToNull(user.getLogin());
                    var nickname = firstNonBlank(user.getName(), login);
                    return fetchVerifiedEmail(outbound, accessToken).map(emailOptional -> {
                        var email = emailOptional.orElse(null);
                        Map<String, Object> raw = new LinkedHashMap<>();
                        raw.put("id", String.valueOf(user.getId()));
                        putIfPresent(raw, "login", login);
                        putIfPresent(raw, "name", trimToNull(user.getName()));
                        putIfPresent(raw, "avatar_url", trimToNull(user.getAvatarUrl()));
                        putIfPresent(raw, "html_url", trimToNull(user.getHtmlUrl()));
                        return new ThirdPartyIdentity(
                                ID,
                                String.valueOf(user.getId()),
                                login,
                                nickname,
                                trimToNull(user.getAvatarUrl()),
                                email,
                                email != null,
                                raw);
                    });
                });
    }

    private Mono<java.util.Optional<String>> fetchVerifiedEmail(OutboundClient outbound, String accessToken) {
        return get(outbound, EMAILS_ENDPOINT, headers -> authorizedHeaders(headers, accessToken), "GitHub email query")
                .map(body -> {
                    try {
                        List<GithubEmail> emails = MAPPER.readValue(body, new TypeReference<List<GithubEmail>>() {});
                        return emails.stream()
                                .filter(GithubEmail::isPrimary)
                                .filter(GithubEmail::isVerified)
                                .map(email -> trimToNull(email.getEmail()))
                                .filter(StringUtils::hasText)
                                .findFirst();
                    } catch (JacksonException e) {
                        return java.util.Optional.<String>empty();
                    }
                })
                .onErrorReturn(java.util.Optional.empty())
                .defaultIfEmpty(java.util.Optional.empty());
    }

    private static void baseHeaders(HttpHeaders headers) {
        headers.set(HttpHeaders.USER_AGENT, USER_AGENT);
        headers.set(HttpHeaders.ACCEPT, "application/json");
    }

    private static void authorizedHeaders(HttpHeaders headers, String accessToken) {
        baseHeaders(headers);
        headers.setBearerAuth(accessToken);
        headers.set("X-GitHub-Api-Version", "2022-11-28");
    }

    private static String firstNonBlank(String first, String second) {
        if (StringUtils.hasText(first)) {
            return first.trim();
        }
        return second;
    }

    private static void putIfPresent(Map<String, Object> target, String key, String value) {
        if (StringUtils.hasText(value)) {
            target.put(key, value);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class GithubTokenResponse {
        @JsonProperty("access_token")
        private String accessToken;

        @JsonProperty("token_type")
        private String tokenType;

        private String scope;

        private String error;

        @JsonProperty("error_description")
        private String errorDescription;

        public String getAccessToken() {
            return accessToken;
        }

        public String getError() {
            return error;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class GithubUser {
        private Long id;
        private String login;
        private String name;

        @JsonProperty("avatar_url")
        private String avatarUrl;

        @JsonProperty("html_url")
        private String htmlUrl;

        private String email;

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

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class GithubEmail {
        private String email;
        private boolean primary;
        private boolean verified;

        public String getEmail() {
            return email;
        }

        public boolean isPrimary() {
            return primary;
        }

        public boolean isVerified() {
            return verified;
        }
    }
}
