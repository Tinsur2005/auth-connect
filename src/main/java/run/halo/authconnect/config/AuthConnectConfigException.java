package run.halo.authconnect.config;

/**
 * Thrown when plugin configuration itself is invalid, for example a missing Secret or an invalid proxy address. Details
 * never contain secret values.
 */
public class AuthConnectConfigException extends RuntimeException {

    public AuthConnectConfigException(String message) {
        super(message);
    }

    public AuthConnectConfigException(String message, Throwable cause) {
        super(message, cause);
    }
}
