package run.halo.authconnect.config;

import java.nio.charset.StandardCharsets;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Mono;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.app.extension.Secret;
import run.halo.app.plugin.ReactiveSettingFetcher;

/** Reads plugin settings and resolves Secret references. Missing or invalid configuration always fails closed. */
@Slf4j
@Component
@RequiredArgsConstructor
public class AuthConnectSettings {

    public static final String GROUP_NETWORK = "network";

    public static final String GROUP_PASSKEY = "passkey";

    static final String CLIENT_SECRET_KEY = "clientSecret";

    static final String PROXY_PASSWORD_KEY = "proxyPassword";

    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 10_000;

    private static final int DEFAULT_RESPONSE_TIMEOUT_MS = 15_000;

    private static final int DEFAULT_MAX_HEADER_BYTES = 65_536;

    private final ReactiveSettingFetcher settingFetcher;

    private final ReactiveExtensionClient client;

    /** Raw setting of a provider without resolving the Secret. Missing group yields an empty setting object. */
    public Mono<ProviderSetting> providerSetting(String providerId) {
        return settingFetcher.fetch(providerId, ProviderSetting.class).defaultIfEmpty(new ProviderSetting());
    }

    /** Resolved configuration of a provider. Fails when clientId or client secret is missing. */
    public Mono<ProviderConfig> providerConfig(String providerId) {
        return providerSetting(providerId).flatMap(setting -> {
            var clientId = trimToEmpty(setting.getClientId());
            if (!StringUtils.hasText(clientId)) {
                return Mono.error(new ProviderNotConfiguredException(providerId, "Client ID is empty"));
            }
            var secretName = trimToEmpty(setting.getClientSecret());
            if (!StringUtils.hasText(secretName)) {
                return Mono.error(new ProviderNotConfiguredException(providerId, "Client Secret is not selected"));
            }
            return readSecretValue(secretName, CLIENT_SECRET_KEY)
                    .onErrorMap(
                            e -> !(e instanceof ProviderNotConfiguredException),
                            e -> new ProviderNotConfiguredException(providerId, "Client Secret cannot be read"))
                    .map(secret -> new ProviderConfig(
                            providerId,
                            clientId,
                            secret,
                            trimToEmpty(setting.getCallbackUrl()),
                            trimToEmpty(setting.getScope())));
        });
    }

    /** Passkey (WebAuthn) settings. Missing group yields defaults with passkey enabled. */
    public Mono<PasskeySetting> passkeySetting() {
        return settingFetcher.fetch(GROUP_PASSKEY, PasskeySetting.class).defaultIfEmpty(new PasskeySetting());
    }

    /**
     * Resolved outbound network configuration. Without any network settings it returns defaults with proxy disabled.
     */
    public Mono<NetworkConfig> networkConfig() {
        return settingFetcher
                .fetch(GROUP_NETWORK, NetworkSetting.class)
                .defaultIfEmpty(new NetworkSetting())
                .flatMap(setting -> {
                    var connectTimeout = clamp(setting.getConnectTimeoutMs(), 1000, 60_000, DEFAULT_CONNECT_TIMEOUT_MS);
                    var responseTimeout =
                            clamp(setting.getResponseTimeoutMs(), 1000, 60_000, DEFAULT_RESPONSE_TIMEOUT_MS);
                    var maxHeaderBytes =
                            clamp(setting.getMaxResponseHeaderBytes(), 8192, 1_048_576, DEFAULT_MAX_HEADER_BYTES);

                    if (!setting.isProxyEnabled()) {
                        return Mono.just(new NetworkConfig(
                                false, null, 0, null, null, connectTimeout, responseTimeout, maxHeaderBytes));
                    }

                    var host = trimToEmpty(setting.getProxyHost());
                    var port = setting.getProxyPort();
                    if (!StringUtils.hasText(host)
                            || host.contains("://")
                            || host.chars().anyMatch(Character::isWhitespace)
                            || port < 1
                            || port > 65_535) {
                        return Mono.error(new AuthConnectConfigException("HTTP proxy host or port is invalid"));
                    }

                    var username = trimToEmpty(setting.getProxyUsername());
                    if (!StringUtils.hasText(username)) {
                        return Mono.just(new NetworkConfig(
                                true, host, port, null, null, connectTimeout, responseTimeout, maxHeaderBytes));
                    }

                    var passwordSecretName = trimToEmpty(setting.getProxyPassword());
                    if (!StringUtils.hasText(passwordSecretName)) {
                        return Mono.just(new NetworkConfig(
                                true, host, port, username, "", connectTimeout, responseTimeout, maxHeaderBytes));
                    }

                    return readSecretValue(passwordSecretName, PROXY_PASSWORD_KEY)
                            .map(password -> new NetworkConfig(
                                    true,
                                    host,
                                    port,
                                    username,
                                    password,
                                    connectTimeout,
                                    responseTimeout,
                                    maxHeaderBytes));
                });
    }

    private Mono<String> readSecretValue(String secretName, String key) {
        return client.fetch(Secret.class, secretName)
                .filter(secret ->
                        secret.getMetadata() == null || secret.getMetadata().getDeletionTimestamp() == null)
                .switchIfEmpty(Mono.error(new AuthConnectConfigException("Secret not found")))
                .flatMap(secret -> {
                    var value = extractSecretValue(secret, key);
                    if (!StringUtils.hasText(value)) {
                        return Mono.error(new AuthConnectConfigException("Secret key is missing"));
                    }
                    return Mono.just(value);
                });
    }

    static String extractSecretValue(Secret secret, String key) {
        if (secret.getStringData() != null) {
            var value = secret.getStringData().get(key);
            if (StringUtils.hasText(value)) {
                return value;
            }
        }
        if (secret.getData() != null) {
            var bytes = secret.getData().get(key);
            if (bytes != null && bytes.length > 0) {
                return new String(bytes, StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static int clamp(int value, int min, int max, int defaultValue) {
        if (value <= 0) {
            return defaultValue;
        }
        return Math.max(min, Math.min(max, value));
    }

    private static String trimToEmpty(String value) {
        return value == null ? "" : value.trim();
    }
}
