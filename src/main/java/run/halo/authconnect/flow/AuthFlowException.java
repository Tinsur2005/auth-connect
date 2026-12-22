package run.halo.authconnect.flow;

/** Signals a rejected third-party login or binding flow with a user-facing error code. */
public class AuthFlowException extends RuntimeException {

    private final AuthErrorCode code;

    public AuthFlowException(AuthErrorCode code) {
        super(code.name());
        this.code = code;
    }

    public AuthFlowException(AuthErrorCode code, String reason) {
        super(code.name() + ": " + reason);
        this.code = code;
    }

    public AuthErrorCode getCode() {
        return code;
    }
}
