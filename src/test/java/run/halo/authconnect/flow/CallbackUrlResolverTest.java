package run.halo.authconnect.flow;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.net.URL;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import run.halo.app.infra.ExternalUrlSupplier;
import run.halo.authconnect.provider.GithubAuthProvider;
import run.halo.authconnect.provider.QqAuthProvider;

class CallbackUrlResolverTest {

    private ExternalUrlSupplier externalUrlSupplier;

    private CallbackUrlResolver resolver;

    @BeforeEach
    void setUp() throws Exception {
        externalUrlSupplier = mock(ExternalUrlSupplier.class);
        when(externalUrlSupplier.getRaw()).thenReturn(new URL("https://blog.example.com"));
        resolver = new CallbackUrlResolver(externalUrlSupplier);
    }

    private MockServerWebExchange exchange() {
        return MockServerWebExchange.from(MockServerHttpRequest.get("https://blog.example.com/oauth/authorization/qq")
                .build());
    }

    @Test
    void usesQqDefaultCallbackPath() {
        var resolved = resolver.resolve(exchange(), new QqAuthProvider(), null);
        assertEquals("/oauth/qq/callback", resolved.path());
        assertEquals("https://blog.example.com/oauth/qq/callback", resolved.fullUrl());
    }

    @Test
    void usesGithubDefaultCallbackPath() {
        var resolved = resolver.resolve(exchange(), new GithubAuthProvider(), "  ");
        assertEquals("/login/oauth2/code/github", resolved.path());
    }

    @Test
    void supportsCustomInSitePath() {
        var resolved = resolver.resolve(exchange(), new QqAuthProvider(), "/custom/qq/callback");
        assertEquals("https://blog.example.com/custom/qq/callback", resolved.fullUrl());
    }

    @Test
    void supportsSameOriginAbsoluteUrl() {
        var resolved = resolver.resolve(exchange(), new QqAuthProvider(), "https://blog.example.com/auth/qq/return");
        assertEquals("/auth/qq/return", resolved.path());
        assertEquals("https://blog.example.com/auth/qq/return", resolved.fullUrl());
    }

    @Test
    void rejectsCrossOriginAbsoluteUrl() {
        assertThrows(
                AuthFlowException.class,
                () -> resolver.resolve(exchange(), new QqAuthProvider(), "https://evil.example.com/oauth/qq/callback"));
    }

    @Test
    void rejectsReservedLoginPath() {
        assertThrows(AuthFlowException.class, () -> resolver.validatePath("/login"));
        assertThrows(AuthFlowException.class, () -> resolver.validatePath("/oauth/authorization/qq"));
        assertThrows(AuthFlowException.class, () -> resolver.validatePath("/api/qq/callback"));
    }

    @Test
    void rejectsIllegalPathCharacters() {
        assertThrows(AuthFlowException.class, () -> resolver.validatePath("/oauth/qq/callback?x=1"));
        assertThrows(AuthFlowException.class, () -> resolver.validatePath("/oauth/../callback"));
        assertThrows(AuthFlowException.class, () -> resolver.validatePath("/oauth//callback"));
        assertThrows(AuthFlowException.class, () -> resolver.validatePath("oauth/qq/callback"));
    }

    @Test
    void resolvePathOnlyWorksForRouting() {
        var path = resolver.resolvePath(new QqAuthProvider(), "https://blog.example.com/anything/qq");
        assertEquals("/anything/qq", path);
    }
}
