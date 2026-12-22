package run.halo.authconnect.config;

import lombok.Data;

/** Plugin setting values of a single third-party provider. */
@Data
public class ProviderSetting {

    private String clientId;

    /** Name of the Halo Secret resource that stores the client secret value. */
    private String clientSecret;

    /** Optional custom callback address. Blank means using the provider's default path. */
    private String callbackUrl;

    /** Optional scope override. */
    private String scope;
}
