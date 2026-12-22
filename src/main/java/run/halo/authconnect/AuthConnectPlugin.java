package run.halo.authconnect;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import run.halo.app.plugin.BasePlugin;
import run.halo.app.plugin.PluginContext;
import run.halo.authconnect.config.OutboundClientFactory;
import run.halo.authconnect.flow.AuthConnectRateLimiter;
import run.halo.authconnect.flow.CallbackRouteRegistry;

/**
 * AuthConnect plugin lifecycle.
 *
 * <p>Runtime resources are initialized in {@link #start()} and released symmetrically in {@link #stop()}. Persistent
 * business data (UserConnection, settings, Secret) belongs to Halo and is never touched in {@link #stop()}.
 */
@Slf4j
@Component
public class AuthConnectPlugin extends BasePlugin {

    private final CallbackRouteRegistry callbackRouteRegistry;

    private final AuthConnectRateLimiter rateLimiter;

    private final OutboundClientFactory outboundClientFactory;

    public AuthConnectPlugin(
            PluginContext pluginContext,
            CallbackRouteRegistry callbackRouteRegistry,
            AuthConnectRateLimiter rateLimiter,
            OutboundClientFactory outboundClientFactory) {
        super(pluginContext);
        this.callbackRouteRegistry = callbackRouteRegistry;
        this.rateLimiter = rateLimiter;
        this.outboundClientFactory = outboundClientFactory;
    }

    @Override
    public void start() {
        callbackRouteRegistry.start();
        log.info("AuthConnect plugin started");
    }

    @Override
    public void stop() {
        callbackRouteRegistry.stop();
        rateLimiter.clear();
        outboundClientFactory.clear();
        log.info("AuthConnect plugin stopped");
    }
}
