package run.halo.authconnect.provider;

/**
 * Thrown when an upstream provider request fails. Messages contain only stage and HTTP status, never tokens, client
 * secrets or authorization codes.
 */
public class ProviderRequestException extends RuntimeException {

    public ProviderRequestException(String message) {
        super(message);
    }

    public ProviderRequestException(String message, Throwable cause) {
        super(message, cause);
    }
}
