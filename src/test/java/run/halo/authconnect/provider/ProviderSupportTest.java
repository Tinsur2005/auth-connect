package run.halo.authconnect.provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

class ProviderSupportTest {

    @Test
    void unwrapsQqJsonResponse() {
        assertEquals("{\"openid\":\"abc\"}", QqAuthProvider.unwrapJson("{\"openid\":\"abc\"}"));
        assertEquals("{\"openid\":\"abc\"}", QqAuthProvider.unwrapJson("callback( {\"openid\":\"abc\"} );"));
    }

    @Test
    void parsesQqResponses() throws Exception {
        var mapper = tools.jackson.databind.json.JsonMapper.shared();
        var me = mapper.readValue("{\"client_id\":\"123\",\"openid\":\"abc\"}", QqAuthProvider.QqMeResponse.class);
        assertEquals("abc", me.getOpenId());

        var token = mapper.readValue(
                "{\"access_token\":\"tok\",\"expires_in\":\"7776000\"}", QqAuthProvider.QqTokenResponse.class);
        assertEquals("tok", token.getAccessToken());

        var info = mapper.readValue(
                "{\"ret\":0,\"msg\":\"\",\"nickname\":\"n\",\"figureurl_qq_2\":\"https://avatar\"}",
                QqAuthProvider.QqUserInfoResponse.class);
        assertEquals(0, info.getRet());
        assertEquals("n", info.getNickname());
        assertEquals("https://avatar", info.getFigureurlQq2());
    }

    @Test
    void identityExposesVerifiedEmailOnly() {
        var verified = new ThirdPartyIdentity(
                "github", "42", "octocat", "The Octocat", "https://avatar", "octo@example.com", true, Map.of());
        var token = verified.toAuthenticationToken();
        assertEquals("github", token.getAuthorizedClientRegistrationId());
        assertEquals("42", token.getPrincipal().getName());
        assertEquals("octocat", token.getPrincipal().getAttribute("login"));
        assertEquals("octo@example.com", token.getPrincipal().getAttribute("email"));

        var unverified = new ThirdPartyIdentity(
                "qq", "openid-1", null, "QQ 用户", null, "not-trusted@example.com", false, Map.of());
        var qqToken = unverified.toAuthenticationToken();
        assertEquals("openid-1", qqToken.getPrincipal().getName());
        assertNull(qqToken.getPrincipal().getAttribute("email"));
        assertNull(qqToken.getPrincipal().getAttribute("login"));
        assertEquals("QQ 用户", qqToken.getPrincipal().getAttribute("name"));
        assertFalse(unverified.emailVerified());
        assertTrue(unverified.rawAttributes().isEmpty());
    }
}
