package run.halo.authconnect.passkey;

import java.nio.charset.StandardCharsets;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.security.web.server.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/** Renders the self-contained passkey login and account management pages. */
@Component
public class PasskeyPageRenderer {

    private static final String CSS = loadResource("static/passkey.css");

    private static final String LOGIN_JS = loadResource("static/passkey-login.js");

    private static final String ACCOUNT_JS = loadResource("static/passkey-account.js");

    private static final String ICON = """
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="8" cy="8" r="4"></circle>
              <path d="M11 11l9 9m-4-4 2-2m-5-1 2-2"></path>
            </svg>
            """;

    public Mono<Void> renderLogin(ServerWebExchange exchange) {
        return csrfMeta(exchange).flatMap(csrf -> {
            var html = template("通行密钥登录", """
                    <div class="pk-card">
                      <div class="pk-brand">
                        <span class="pk-icon">%s</span>
                        <div>
                          <h1>使用通行密钥登录</h1>
                          <p class="pk-subtitle">通过 Windows Hello、手机或安全密钥完成验证。</p>
                        </div>
                      </div>
                      <div class="pk-form">
                        <label class="pk-label">
                          用户名（可选）
                          <input id="passkey-username" class="pk-input" type="text" autocomplete="username webauthn"
                            placeholder="留空可直接选择已保存的通行密钥" />
                        </label>
                        <button id="passkey-login-btn" class="pk-btn pk-btn-primary" type="button">使用通行密钥登录</button>
                      </div>
                      <div id="passkey-alert" class="pk-alert" role="alert"></div>
                      <p class="pk-hint">通行密钥保存在你的设备中，私钥不会上传到服务器。首次使用请先登录账号，然后在个人中心的账号绑定中点击「通行密钥」进行添加。</p>
                      <div class="pk-footer">
                        <a class="pk-link" href="/login">使用其他方式登录</a>
                        <a class="pk-link" href="/login/passkey/account">管理通行密钥</a>
                      </div>
                    </div>
                    """.formatted(ICON), LOGIN_JS, csrf);
            return html(exchange, HttpStatus.OK, html);
        });
    }

    public Mono<Void> renderAccount(ServerWebExchange exchange, String username, String backHref) {
        return csrfMeta(exchange).flatMap(csrf -> {
            var escapedUser = escape(username);
            var escapedBack = escape(backHref);
            var html = template("通行密钥管理", """
                    <div class="pk-card pk-wide">
                      <div class="pk-brand">
                        <span class="pk-icon">%s</span>
                        <div>
                          <h1>通行密钥管理</h1>
                          <p class="pk-subtitle">当前账号：%s · 管理用于无密码登录此账号的通行密钥。</p>
                        </div>
                      </div>
                      <div class="pk-add-row">
                        <input id="passkey-name" class="pk-input" type="text" maxlength="64"
                          placeholder="设备名称（可选，例如 Windows 电脑）" />
                        <button id="passkey-add-btn" class="pk-btn pk-btn-primary" type="button">添加通行密钥</button>
                      </div>
                      <div id="passkey-alert" class="pk-alert" role="alert"></div>
                      <div id="passkey-list" class="pk-list" aria-live="polite"></div>
                      <p class="pk-hint">每个账号最多可添加 10 个通行密钥。删除后对应设备将不能再用于登录，仍可使用密码或其他登录方式。</p>
                      <div class="pk-footer">
                        <a class="pk-link" href="%s">返回个人中心</a>
                        <a class="pk-link" href="/login/passkey">使用通行密钥登录</a>
                      </div>
                    </div>
                    """.formatted(ICON, escapedUser, escapedBack), ACCOUNT_JS, csrf);
            return html(exchange, HttpStatus.OK, html);
        });
    }

    public Mono<Void> renderUnavailable(ServerWebExchange exchange, String message) {
        var html = template("通行密钥登录", """
                <div class="pk-card">
                  <div class="pk-brand">
                    <span class="pk-icon">%s</span>
                    <div>
                      <h1>通行密钥登录不可用</h1>
                      <p class="pk-subtitle">%s</p>
                    </div>
                  </div>
                  <div class="pk-footer">
                    <a class="pk-link" href="/login">返回登录页</a>
                  </div>
                </div>
                """.formatted(ICON, escape(message)), "", new CsrfMeta("", ""));
        return html(exchange, HttpStatus.BAD_REQUEST, html);
    }

    private Mono<CsrfMeta> csrfMeta(ServerWebExchange exchange) {
        Object attribute = exchange.getAttribute(CsrfToken.class.getName());
        if (attribute == null) {
            attribute = exchange.getAttribute("_csrf");
        }
        if (attribute instanceof CsrfToken token) {
            return Mono.just(new CsrfMeta(token.getHeaderName(), token.getToken()));
        }
        if (attribute instanceof Mono<?> mono) {
            return mono.filter(CsrfToken.class::isInstance)
                    .cast(CsrfToken.class)
                    .map(token -> new CsrfMeta(token.getHeaderName(), token.getToken()))
                    .switchIfEmpty(Mono.just(new CsrfMeta("", "")))
                    .onErrorReturn(new CsrfMeta("", ""));
        }
        return Mono.just(new CsrfMeta("", ""));
    }

    private static String template(String title, String body, String script, CsrfMeta csrf) {
        var scriptTag = script == null || script.isBlank() ? "" : "<script>\n" + script + "\n</script>";
        return """
                <!DOCTYPE html>
                <html lang="zh-CN">
                <head>
                  <meta charset="UTF-8" />
                  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                  <meta name="robots" content="noindex, nofollow" />
                  <meta name="csrf-header" content="%s" />
                  <meta name="csrf-token" content="%s" />
                  <title>%s</title>
                  <style>
                %s
                  </style>
                </head>
                <body>
                  <main>
                %s
                  </main>
                %s
                </body>
                </html>
                """.formatted(escape(csrf.header()), escape(csrf.token()), escape(title), CSS, body, scriptTag);
    }

    private static Mono<Void> html(ServerWebExchange exchange, HttpStatus status, String html) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8));
        response.getHeaders().setCacheControl("no-store");
        response.getHeaders().set(HttpHeaders.PRAGMA, "no-cache");
        response.getHeaders().set("X-Frame-Options", "SAMEORIGIN");
        response.getHeaders().set("Referrer-Policy", "same-origin");
        var bytes = html.getBytes(StandardCharsets.UTF_8);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
    }

    private static String loadResource(String path) {
        try (var input = PasskeyPageRenderer.class.getClassLoader().getResourceAsStream(path)) {
            if (input == null) {
                return "";
            }
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (Exception error) {
            return "";
        }
    }

    private static String escape(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private record CsrfMeta(String header, String token) {}
}
