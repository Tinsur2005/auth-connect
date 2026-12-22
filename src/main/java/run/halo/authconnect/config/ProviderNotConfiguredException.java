package run.halo.authconnect.config;

/** Thrown when a provider has not been fully configured. */
public class ProviderNotConfiguredException extends RuntimeException {

    public ProviderNotConfiguredException(String providerId) {
        super("Provider [" + providerId + "] is not configured");
    }

    public ProviderNotConfiguredException(String providerId, String reason) {
        super("Provider [" + providerId + "] is not configured: " + reason);
    }
}
