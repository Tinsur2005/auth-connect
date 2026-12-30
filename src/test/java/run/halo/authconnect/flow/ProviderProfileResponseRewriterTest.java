package run.halo.authconnect.flow;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class ProviderProfileResponseRewriterTest {

    @Test
    void rewritesBoundProviderWithThirdPartyProfile() throws Exception {
        var mapper = JsonMapper.shared();
        var original = "[{\"name\":\"qq\",\"displayName\":\"QQ\",\"description\":\"使用 QQ 账号登录\","
                + "\"logo\":\"/plugins/auth-connect/assets/static/qq.svg\",\"isBound\":true},"
                + "{\"name\":\"github\",\"displayName\":\"GitHub\",\"isBound\":false}]";
        var profiles = Map.of("qq", new ProviderProfileResponseRewriter.BoundProfile("小企鹅", "10001", "https://avatar"));

        var rewritten = ProviderProfileResponseRewriter.rewrite(original.getBytes(StandardCharsets.UTF_8), profiles);
        var root = mapper.readTree(rewritten);

        var qq = root.get(0);
        assertEquals("小企鹅", qq.get("displayName").asString());
        assertEquals("https://avatar", qq.get("logo").asString());
        assertTrue(qq.get("description").asString().contains("已绑定 QQ"));

        var github = root.get(1);
        assertEquals("GitHub", github.get("displayName").asString());
        assertFalse(github.has("logo"));
    }

    @Test
    void skipsOnlyConsoleReferer() {
        assertTrue(ProviderProfileResponseRewriter.isConsoleReferer(
                "https://www.tinsur.cn/console/settings?group=authProviders"));
        assertTrue(ProviderProfileResponseRewriter.isConsoleReferer("https://www.tinsur.cn/console"));
        assertFalse(ProviderProfileResponseRewriter.isConsoleReferer(
                "https://www.tinsur.cn/uc/profile?tab=authentication"));
        assertFalse(ProviderProfileResponseRewriter.isConsoleReferer("https://www.tinsur.cn/uc"));
        assertFalse(
                ProviderProfileResponseRewriter.isConsoleReferer("https://www.tinsur.cn/authors/tinsur?tab=security"));
        assertFalse(ProviderProfileResponseRewriter.isConsoleReferer("https://www.tinsur.cn/consolex/settings"));
        assertFalse(ProviderProfileResponseRewriter.isConsoleReferer(null));
        assertFalse(ProviderProfileResponseRewriter.isConsoleReferer(""));
    }
}
