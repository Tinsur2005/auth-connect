package run.halo.authconnect.passkey;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.web.server.csrf.CsrfToken;
import org.springframework.security.web.server.csrf.DefaultCsrfToken;
import reactor.core.publisher.Mono;

class PasskeyPageRendererTest {

    private final PasskeyPageRenderer renderer = new PasskeyPageRenderer();

    @Test
    void rendersSelfContainedLoginPage() {
        var exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/login/passkey").build());
        renderer.renderLogin(exchange).block();
        var html = exchange.getResponse().getBodyAsString().block();
        assertTrue(html.contains("使用通行密钥登录"));
        assertTrue(html.contains("navigator.credentials.get"));
        assertTrue(html.contains("navigator.credentials.create") == false);
        assertTrue(html.contains("/login/passkey/login/options"));
        assertTrue(html.contains("<style>"));
    }

    @Test
    void injectsCsrfMetaFromExchangeAttribute() {
        var exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/login/passkey").build());
        var token = new DefaultCsrfToken("X-XSRF-TOKEN", "_csrf", "masked-token");
        exchange.getAttributes().put(CsrfToken.class.getName(), Mono.just(token));
        renderer.renderLogin(exchange).block();
        var html = exchange.getResponse().getBodyAsString().block();
        assertTrue(html.contains("name=\"csrf-header\" content=\"X-XSRF-TOKEN\""));
        assertTrue(html.contains("name=\"csrf-token\" content=\"masked-token\""));
    }

    @Test
    void rendersAccountPageAndEscapesUsername() {
        var exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/login/passkey/account").build());
        renderer.renderAccount(exchange, "a<b>\"c", "/uc?tab=security").block();
        var html = exchange.getResponse().getBodyAsString().block();
        assertTrue(html.contains("通行密钥管理"));
        assertTrue(html.contains("a&lt;b&gt;&quot;c"));
        assertFalse(html.contains("a<b>\"c"));
        assertTrue(html.contains("navigator.credentials.create"));
        assertTrue(html.contains("/uc?tab=security"));
    }

    @Test
    void rendersUnavailablePage() {
        var exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/login/passkey").build());
        renderer.renderUnavailable(exchange, "通行密钥需要 HTTPS 访问").block();
        var html = exchange.getResponse().getBodyAsString().block();
        assertTrue(html.contains("通行密钥登录不可用"));
        assertTrue(html.contains("通行密钥需要 HTTPS 访问"));
        assertFalse(html.contains("<script>"));
    }
}
