package run.halo.authconnect;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import run.halo.app.extension.SchemeManager;
import run.halo.app.plugin.PluginContext;
import run.halo.authconnect.config.OutboundClientFactory;
import run.halo.authconnect.flow.AuthConnectRateLimiter;
import run.halo.authconnect.flow.CallbackRouteRegistry;
import run.halo.authconnect.passkey.PasskeyCredential;

@ExtendWith(MockitoExtension.class)
class AuthConnectPluginTest {

    @Mock
    PluginContext context;

    @Mock
    CallbackRouteRegistry callbackRouteRegistry;

    @Mock
    AuthConnectRateLimiter rateLimiter;

    @Mock
    OutboundClientFactory outboundClientFactory;

    @Mock
    SchemeManager schemeManager;

    @InjectMocks
    AuthConnectPlugin plugin;

    @Test
    void lifecycle() {
        plugin.start();
        verify(callbackRouteRegistry).start();
        verify(schemeManager).register(eq(PasskeyCredential.class), any());

        plugin.stop();
        verify(callbackRouteRegistry).stop();
        verify(schemeManager).get(PasskeyCredential.class);
        verify(rateLimiter).clear();
        verify(outboundClientFactory).clear();
    }
}
