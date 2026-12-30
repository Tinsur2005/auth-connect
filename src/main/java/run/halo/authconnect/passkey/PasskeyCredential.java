package run.halo.authconnect.passkey;

import java.time.Instant;
import lombok.Data;
import lombok.EqualsAndHashCode;
import run.halo.app.extension.AbstractExtension;
import run.halo.app.extension.GVK;

/** A passkey (WebAuthn credential) bound to a Halo user. The private key never leaves the user's device. */
@Data
@EqualsAndHashCode(callSuper = true)
@GVK(
        group = "authconnect.halo.run",
        version = "v1alpha1",
        kind = "PasskeyCredential",
        singular = "passkeycredential",
        plural = "passkeycredentials")
public class PasskeyCredential extends AbstractExtension {

    private PasskeyCredentialSpec spec;

    @Data
    public static class PasskeyCredentialSpec {

        private String username;

        /** Base64url encoded credential ID. */
        private String credentialId;

        /** Base64url encoded CBOR attestation object, containing the attested credential public key. */
        private String attestationObject;

        /** Last accepted authenticator signature counter. */
        private long signCount;

        /** User supplied device name. */
        private String name;

        /** Comma separated authenticator transports reported during registration. */
        private String transports;

        /** Authenticator AAGUID, when provided. */
        private String aaguid;

        private Instant createdAt;

        private Instant lastUsedAt;

        private Instant updatedAt;
    }
}
