package run.halo.authconnect.flow;

import java.net.URI;
import java.net.URL;
import java.util.Locale;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import run.halo.app.infra.ExternalUrlSupplier;
import run.halo.authconnect.provider.ThirdPartyAuthProvider;

/**
 * Resolves and validates provider callback addresses.
 *
 * <p>A callback setting may be blank (use provider default path), an in-site path starting with {@code /}, or an
 * absolute http(s) URL that must be same-origin with the configured site external URL. Callback addresses only come
 * from server-side configuration, never from request parameters.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class CallbackUrlResolver {

    private static final int MAX_PATH_LENGTH = 512;

    private static final String[] RESERVED_PREFIXES = {
        "/api/",
        "/apis/",
        "/actuator/",
        "/assets/",
        "/upload/",
        "/console/",
        "/uc/",
        "/sudo/",
        "/challenges/",
        "/logout/",
        "/signup/",
        "/password-reset/",
        "/complete-profile/",
        "/login/social",
        "/login/email-code",
        "/login/impersonate",
        "/oauth/authorization/"
    };

    private static final String[] RESERVED_EXACT = {
        "/login", "/logout", "/signup", "/uc", "/console", "/password-reset", "/complete-profile", "/challenges"
    };

    private final ExternalUrlSupplier externalUrlSupplier;

    public record ResolvedCallback(String fullUrl, String path) {}

    public ResolvedCallback resolve(
            ServerWebExchange exchange, ThirdPartyAuthProvider provider, String callbackUrlSetting) {
        var raw = callbackUrlSetting == null ? "" : callbackUrlSetting.trim();
        if (raw.isEmpty() || raw.startsWith("/")) {
            var path = validatePath(raw.isEmpty() ? provider.defaultCallbackPath() : raw);
            return new ResolvedCallback(joinBase(siteBase(exchange), path), path);
        }
        URI uri = parseUri(raw);
        validateAbsoluteUri(uri);
        var configured = externalUrlSupplier.getRaw();
        if (configured == null) {
            throw invalid("Site external URL is not configured for absolute callback URL");
        }
        var siteUri = toUri(configured);
        if (!sameOrigin(siteUri, uri)) {
            throw invalid("Absolute callback URL must be same-origin with site external URL");
        }
        var path = validatePath(uri.getPath());
        var fullUrl = uri.getScheme().toLowerCase(Locale.ROOT) + "://" + uri.getRawAuthority() + path;
        return new ResolvedCallback(fullUrl, path);
    }

    /** Resolves only the callback path for routing. Full validation happens before issuing an authorization request. */
    public String resolvePath(ThirdPartyAuthProvider provider, String callbackUrlSetting) {
        var raw = callbackUrlSetting == null ? "" : callbackUrlSetting.trim();
        if (raw.isEmpty()) {
            return validatePath(provider.defaultCallbackPath());
        }
        if (raw.startsWith("/")) {
            return validatePath(raw);
        }
        URI uri = parseUri(raw);
        validateAbsoluteUri(uri);
        return validatePath(uri.getPath());
    }

    public String validatePath(String path) {
        if (!StringUtils.hasText(path)) {
            throw invalid("Callback path is empty");
        }
        if (!path.startsWith("/") || path.length() > MAX_PATH_LENGTH || path.endsWith("/")) {
            throw invalid("Callback path format is invalid");
        }
        if (path.contains("//") || path.contains("..") || path.contains("?") || path.contains("#")) {
            throw invalid("Callback path contains illegal sequence");
        }
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            boolean allowed = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '/'
                    || c == '-'
                    || c == '_'
                    || c == '.';
            if (!allowed) {
                throw invalid("Callback path contains illegal character");
            }
        }
        if (isReservedPath(path)) {
            throw invalid("Callback path conflicts with reserved Halo path");
        }
        return path;
    }

    static boolean isReservedPath(String path) {
        for (var reserved : RESERVED_EXACT) {
            if (path.equals(reserved)) {
                return true;
            }
        }
        for (var prefix : RESERVED_PREFIXES) {
            if (path.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private String siteBase(ServerWebExchange exchange) {
        var configured = externalUrlSupplier.getRaw();
        String base;
        if (configured != null) {
            base = configured.toString();
        } else {
            var requestUri = exchange.getRequest().getURI();
            var scheme = requestUri.getScheme() == null ? "http" : requestUri.getScheme();
            var host = requestUri.getHost();
            if (!StringUtils.hasText(host)) {
                host = exchange.getRequest().getHeaders().getFirst(HttpHeaders.HOST);
            }
            if (!StringUtils.hasText(host)) {
                throw invalid("Unable to determine site base URL");
            }
            var port = requestUri.getPort();
            base = scheme + "://" + host + (port > 0 ? ":" + port : "");
        }
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }

    private static String joinBase(String base, String path) {
        return base + path;
    }

    private static URI parseUri(String raw) {
        try {
            var uri = URI.create(raw);
            if (uri.getRawUserInfo() != null) {
                throw invalid("Callback URL must not contain user info");
            }
            return uri;
        } catch (IllegalArgumentException e) {
            throw invalid("Callback URL format is invalid");
        }
    }

    private static void validateAbsoluteUri(URI uri) {
        var scheme = uri.getScheme();
        if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
            throw invalid("Only http or https callback URL is supported");
        }
        if (!StringUtils.hasText(uri.getHost())) {
            throw invalid("Callback URL host is missing");
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw invalid("Callback URL must not contain query or fragment");
        }
    }

    private static boolean sameOrigin(URI site, URI target) {
        if (site.getScheme() == null || site.getHost() == null) {
            return false;
        }
        return site.getScheme().equalsIgnoreCase(target.getScheme())
                && site.getHost().equalsIgnoreCase(target.getHost())
                && effectivePort(site) == effectivePort(target);
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() > 0) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    private static URI toUri(URL url) {
        try {
            return url.toURI();
        } catch (Exception e) {
            throw invalid("Site external URL is invalid");
        }
    }

    private static AuthFlowException invalid(String reason) {
        return new AuthFlowException(AuthErrorCode.CALLBACK_INVALID, reason);
    }
}
