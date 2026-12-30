package run.halo.authconnect.passkey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import run.halo.app.infra.ExternalUrlSupplier;
import run.halo.authconnect.config.AuthConnectSettings;
import run.halo.authconnect.config.PasskeySetting;

@ExtendWith(MockitoExtension.class)
class PasskeyServiceTest {

    @Mock
    AuthConnectSettings settings;

    @Mock
    ExternalUrlSupplier externalUrlSupplier;

    @Mock
    PasskeyCredentialRepository repository;

    @Mock
    PasskeyChallengeStore challengeStore;

    PasskeyService service;

    MockServerWebExchange exchange;

    @BeforeEach
    void setUp() {
        exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/login/passkey").build());
        service = new PasskeyService(settings, externalUrlSupplier, repository, challengeStore);
    }

    private void configureSite(String siteUrl, PasskeySetting setting) throws Exception {
        when(settings.passkeySetting()).thenReturn(Mono.just(setting));
        when(externalUrlSupplier.getRaw()).thenReturn(URI.create(siteUrl).toURL());
    }

    @Test
    void resolvesOriginAndRpIdFromSiteUrl() throws Exception {
        var setting = new PasskeySetting();
        configureSite("https://www.tinsur.cn", setting);

        var config = service.runtimeConfig(exchange).block();
        assertEquals("https://www.tinsur.cn", config.origin());
        assertEquals("www.tinsur.cn", config.rpId());
        assertEquals("Halo", config.rpName());
    }

    @Test
    void allowsConfiguredParentDomainRpId() throws Exception {
        var setting = new PasskeySetting();
        setting.setRpId("tinsur.cn");
        setting.setRpName("Tinsur");
        configureSite("https://www.tinsur.cn", setting);

        var config = service.runtimeConfig(exchange).block();
        assertEquals("tinsur.cn", config.rpId());
        assertEquals("Tinsur", config.rpName());
    }

    @Test
    void rejectsUnrelatedRpId() throws Exception {
        var setting = new PasskeySetting();
        setting.setRpId("example.com");
        configureSite("https://www.tinsur.cn", setting);

        var error = assertThrows(
                PasskeyException.class, () -> service.runtimeConfig(exchange).block());
        assertEquals(HttpStatus.BAD_REQUEST, error.getStatus());
    }

    @Test
    void rejectsPlainHttpForNonLocalHost() throws Exception {
        var setting = new PasskeySetting();
        configureSite("http://www.tinsur.cn", setting);

        var error = assertThrows(
                PasskeyException.class, () -> service.runtimeConfig(exchange).block());
        assertEquals(HttpStatus.BAD_REQUEST, error.getStatus());
    }

    @Test
    void allowsPlainHttpForLocalhost() throws Exception {
        var setting = new PasskeySetting();
        configureSite("http://localhost:8090", setting);

        var config = service.runtimeConfig(exchange).block();
        assertEquals("http://localhost:8090", config.origin());
        assertEquals("localhost", config.rpId());
    }

    @Test
    void rejectsWhenDisabled() throws Exception {
        var setting = new PasskeySetting();
        setting.setEnabled(false);
        when(settings.passkeySetting()).thenReturn(Mono.just(setting));

        var error = assertThrows(
                PasskeyException.class, () -> service.runtimeConfig(exchange).block());
        assertEquals(HttpStatus.FORBIDDEN, error.getStatus());
    }

    @Test
    void buildsRegistrationOptionsWithExcludedCredentials() throws Exception {
        var setting = new PasskeySetting();
        configureSite("https://www.tinsur.cn", setting);

        var existing = new PasskeyCredential();
        var spec = new PasskeyCredential.PasskeyCredentialSpec();
        spec.setCredentialId("existing-id");
        spec.setTransports("internal,hybrid");
        existing.setSpec(spec);
        when(repository.listByUsername("tinsur")).thenReturn(Flux.just(existing));
        when(challengeStore.issue(
                        any(),
                        eq("register"),
                        eq("tinsur"),
                        anyString(),
                        eq("https://www.tinsur.cn"),
                        eq("www.tinsur.cn"),
                        eq("Windows 电脑")))
                .thenReturn(Mono.just(pending("register", "tinsur", "challenge")));

        Map<String, Object> options =
                service.registrationOptions(exchange, "tinsur", "Windows 电脑").block();
        assertEquals("https://www.tinsur.cn", configOrigin(options));
        assertTrue(options.containsKey("challenge"));
        @SuppressWarnings("unchecked")
        var rp = (Map<String, Object>) options.get("rp");
        assertEquals("www.tinsur.cn", rp.get("id"));
        @SuppressWarnings("unchecked")
        var exclude = (List<Map<String, Object>>) options.get("excludeCredentials");
        assertEquals(1, exclude.size());
        assertEquals("existing-id", exclude.get(0).get("id"));
        @SuppressWarnings("unchecked")
        var transports = (List<String>) exclude.get(0).get("transports");
        assertEquals(List.of("internal", "hybrid"), transports);
    }

    @Test
    void loginOptionsWithUsernameRestrictsAllowCredentials() throws Exception {
        var setting = new PasskeySetting();
        configureSite("https://www.tinsur.cn", setting);
        var existing = new PasskeyCredential();
        var spec = new PasskeyCredential.PasskeyCredentialSpec();
        spec.setCredentialId("cred-1");
        existing.setSpec(spec);
        when(repository.listByUsername("tinsur")).thenReturn(Flux.just(existing));
        when(challengeStore.issue(
                        any(),
                        eq("login"),
                        eq("tinsur"),
                        anyString(),
                        eq("https://www.tinsur.cn"),
                        eq("www.tinsur.cn"),
                        eq(null)))
                .thenReturn(Mono.just(pending("login", "tinsur", "challenge")));

        Map<String, Object> options = service.loginOptions(exchange, " tinsur ").block();
        @SuppressWarnings("unchecked")
        var allow = (List<Map<String, Object>>) options.get("allowCredentials");
        assertEquals(1, allow.size());
        assertEquals("cred-1", allow.get(0).get("id"));
    }

    private static PasskeyChallengeStore.PendingPasskeyChallenge pending(
            String type, String username, String challenge) {
        return new PasskeyChallengeStore.PendingPasskeyChallenge(
                type,
                username,
                challenge,
                "https://www.tinsur.cn",
                "www.tinsur.cn",
                "Windows 电脑",
                java.time.Instant.now().plusSeconds(300));
    }

    private static String configOrigin(Map<String, Object> options) {
        @SuppressWarnings("unchecked")
        var rp = (Map<String, Object>) options.get("rp");
        return "https://" + rp.get("id");
    }
}
