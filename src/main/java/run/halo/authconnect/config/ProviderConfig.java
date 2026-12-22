package run.halo.authconnect.config;

/** Resolved runtime configuration of a provider. The client secret is never included in {@link #toString()}. */
public record ProviderConfig(
        String providerId, String clientId, String clientSecret, String callbackUrl, String scope) {

    @Override
    public String toString() {
        return "ProviderConfig[providerId=" + providerId
                + ", clientId=" + clientId
                + ", clientSecret=***"
                + ", callbackUrl=" + callbackUrl
                + ", scope=" + scope + "]";
    }
}
