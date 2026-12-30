package run.halo.authconnect.passkey;

import org.springframework.http.HttpStatus;

/** An expected passkey flow error that is safe to return to the browser. */
public class PasskeyException extends RuntimeException {

    private final HttpStatus status;

    public PasskeyException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public HttpStatus getStatus() {
        return status;
    }
}
