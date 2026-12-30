package run.halo.authconnect.config;

import lombok.Data;

/** Plugin settings for passkey (WebAuthn) login. */
@Data
public class PasskeySetting {

    private boolean enabled = true;

    /** Optional RP ID override, for example {@code tinsur.cn} to cover both apex and www hosts. */
    private String rpId;

    /** Name shown by the browser/OS passkey prompt. */
    private String rpName;
}
