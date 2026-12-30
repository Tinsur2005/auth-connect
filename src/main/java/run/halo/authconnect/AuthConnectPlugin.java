package run.halo.authconnect;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import run.halo.app.extension.SchemeManager;
import run.halo.app.extension.index.IndexSpecs;
import run.halo.app.plugin.BasePlugin;
import run.halo.app.plugin.PluginContext;
import run.halo.authconnect.config.OutboundClientFactory;
import run.halo.authconnect.flow.AuthConnectRateLimiter;
import run.halo.authconnect.flow.CallbackRouteRegistry;
import run.halo.authconnect.passkey.PasskeyCredential;

/**
 * AuthConnect plugin lifecycle.
 *
 * <p>Runtime resources are initialized in {@link #start()} and released symmetrically in {@link #stop()}. Persistent
 * business data (UserConnection, PasskeyCredential, settings, Secret) belongs to Halo and is never touched in
 * {@link #stop()}.
 */
@Slf4j
@Component
public class AuthConnectPlugin extends BasePlugin {

    private final CallbackRouteRegistry callbackRouteRegistry;

    private final AuthConnectRateLimiter rateLimiter;

    private final OutboundClientFactory outboundClientFactory;

    private final SchemeManager schemeManager;

    public AuthConnectPlugin(
            PluginContext pluginContext,
            CallbackRouteRegistry callbackRouteRegistry,
            AuthConnectRateLimiter rateLimiter,
            OutboundClientFactory outboundClientFactory,
            SchemeManager schemeManager) {
        super(pluginContext);
        this.callbackRouteRegistry = callbackRouteRegistry;
        this.rateLimiter = rateLimiter;
        this.outboundClientFactory = outboundClientFactory;
        this.schemeManager = schemeManager;
    }

    @Override
    public void start() {
        registerPasskeyScheme();
        callbackRouteRegistry.start();
        log.info("AuthConnect plugin started");
    }

    @Override
    public void stop() {
        callbackRouteRegistry.stop();
        unregisterPasskeyScheme();
        rateLimiter.clear();
        outboundClientFactory.clear();
        log.info("AuthConnect plugin stopped");
    }

    private void registerPasskeyScheme() {
        try {
            schemeManager.register(PasskeyCredential.class, indexSpecs -> {
                indexSpecs.add(IndexSpecs.<PasskeyCredential, String>single("spec.username", String.class)
                        .indexFunc(credential -> credential.getSpec() == null
                                ? null
                                : credential.getSpec().getUsername()));
                indexSpecs.add(IndexSpecs.<PasskeyCredential, String>single("spec.credentialId", String.class)
                        .indexFunc(credential -> credential.getSpec() == null
                                ? null
                                : credential.getSpec().getCredentialId()));
            });
        } catch (Exception error) {
            log.warn("Failed to register PasskeyCredential scheme: {}", error.getMessage());
        }
    }

    private void unregisterPasskeyScheme() {
        try {
            schemeManager.unregister(schemeManager.get(PasskeyCredential.class));
        } catch (Exception error) {
            log.debug("PasskeyCredential scheme was not registered: {}", error.getMessage());
        }
    }
}
