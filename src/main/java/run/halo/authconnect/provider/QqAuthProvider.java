package run.halo.authconnect.provider;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Mono;
import run.halo.authconnect.config.OutboundClient;
import run.halo.authconnect.config.ProviderConfig;

/**
 * QQ Connect (QQ Internet) OAuth2 provider.
 *
 * <p>QQ differs from standard OAuth2 in several ways: token responses may be form encoded, the openid must be fetched
 * from a separate {@code me} endpoint whose response may be JSONP wrapped, and user info requires appid + openid. All
 * differences are isolated here.
 */
@Component
public class QqAuthProvider extends AbstractOAuth2Provider {

    public static final String ID = "qq";

    static final String DEFAULT_CALLBACK_PATH = "/oauth/qq/callback";

    static final String DEFAULT_SCOPE = "get_user_info";

    private static final String AUTHORIZE_ENDPOINT = "https://graph.qq.com/oauth2.0/authorize";

    private static final String TOKEN_ENDPOINT = "https://graph.qq.com/oauth2.0/token";

    private static final String ME_ENDPOINT = "https://graph.qq.com/oauth2.0/me";

    private static final String USER_INFO_ENDPOINT = "https://graph.qq.com/user/get_user_info";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String displayName() {
        return "QQ";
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
        var tokenUrl = urlWithParams(
                TOKEN_ENDPOINT,
                Map.of(
                        "grant_type", "authorization_code",
                        "client_id", config.clientId(),
                        "client_secret", config.clientSecret(),
                        "code", context.code(),
                        "redirect_uri", context.redirectUri(),
                        "fmt", "json"));
        return get(outbound, tokenUrl, null, "QQ token exchange").flatMap(body -> {
            var accessToken = parseAccessToken(body);
            return fetchOpenId(outbound, accessToken)
                    .flatMap(openId -> fetchUserInfo(outbound, accessToken, config.clientId(), openId));
        });
    }

    private String parseAccessToken(String body) {
        var trimmed = body == null ? "" : body.trim();
        String accessToken;
        Object error = null;
        if (trimmed.startsWith("{")) {
            var token = parseJson(trimmed, QqTokenResponse.class, "QQ token exchange");
            accessToken = token.getAccessToken();
            error = token.getError();
        } else {
            var values = parseForm(trimmed);
            accessToken = values.get("access_token");
            error = values.get("error");
        }
        if (error != null || !StringUtils.hasText(accessToken)) {
            throw new ProviderRequestException("QQ token exchange was rejected" + describeError(error));
        }
        return accessToken.trim();
    }

    private static String describeError(Object error) {
        return error == null ? "" : " (error=" + error + ")";
    }

    private Mono<String> fetchOpenId(OutboundClient outbound, String accessToken) {
        var url = urlWithParams(ME_ENDPOINT, Map.of("access_token", accessToken, "fmt", "json"));
        return get(outbound, url, null, "QQ openid query").flatMap(body -> {
            var json = unwrapJson(body);
            var me = parseJson(json, QqMeResponse.class, "QQ openid query");
            var openId = trimToNull(me.getOpenId());
            if (openId == null || me.getError() != null) {
                return Mono.error(new ProviderRequestException("QQ openid response was rejected"));
            }
            return Mono.just(openId);
        });
    }

    private Mono<ThirdPartyIdentity> fetchUserInfo(
            OutboundClient outbound, String accessToken, String clientId, String openId) {
        var url = urlWithParams(
                USER_INFO_ENDPOINT,
                Map.of(
                        "access_token", accessToken,
                        "oauth_consumer_key", clientId,
                        "openid", openId,
                        "fmt", "json"));
        return get(outbound, url, null, "QQ user info query").flatMap(body -> {
            var info = parseJson(unwrapJson(body), QqUserInfoResponse.class, "QQ user info query");
            if (info.getRet() == null || info.getRet() != 0) {
                return Mono.error(new ProviderRequestException(
                        "QQ user info query was rejected (ret=" + info.getRet() + ", msg=" + info.getMsg() + ")"));
            }
            var nickname = trimToNull(info.getNickname());
            var avatar = trimToNull(info.getFigureurlQq2());
            if (avatar == null) {
                avatar = trimToNull(info.getFigureurlQq());
            }
            Map<String, Object> raw = new LinkedHashMap<>();
            raw.put("openid", openId);
            if (nickname != null) {
                raw.put("nickname", nickname);
            }
            if (StringUtils.hasText(info.getGender())) {
                raw.put("gender", info.getGender().trim());
            }
            if (avatar != null) {
                raw.put("avatar_url", avatar);
            }
            var identity = new ThirdPartyIdentity(ID, openId, null, nickname, avatar, null, false, raw);
            return Mono.just(identity);
        });
    }

    /** QQ may wrap JSON responses in a JSONP callback like {@code callback( {...} );}. */
    static String unwrapJson(String body) {
        var trimmed = body == null ? "" : body.trim();
        if (trimmed.startsWith("{")) {
            return trimmed;
        }
        var start = trimmed.indexOf('{');
        var end = trimmed.lastIndexOf('}');
        if (start < 0 || end <= start) {
            throw new ProviderRequestException("QQ response is not valid JSON");
        }
        return trimmed.substring(start, end + 1);
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class QqTokenResponse {
        @JsonProperty("access_token")
        private String accessToken;

        @JsonProperty("expires_in")
        private Long expiresIn;

        @JsonProperty("refresh_token")
        private String refreshToken;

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
    static class QqMeResponse {
        @JsonProperty("openid")
        private String openid;

        private Object error;

        @JsonProperty("error_description")
        private String errorDescription;

        public String getOpenId() {
            return openid;
        }

        public Object getError() {
            return error;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class QqUserInfoResponse {
        private Integer ret;

        private String msg;

        private String nickname;

        @JsonProperty("figureurl_qq_2")
        private String figureurlQq2;

        @JsonProperty("figureurl_qq")
        private String figureurlQq;

        private String gender;

        public Integer getRet() {
            return ret;
        }

        public String getMsg() {
            return msg;
        }

        public String getNickname() {
            return nickname;
        }

        public String getFigureurlQq2() {
            return figureurlQq2;
        }

        public String getFigureurlQq() {
            return figureurlQq;
        }

        public String getGender() {
            return gender;
        }
    }
}
