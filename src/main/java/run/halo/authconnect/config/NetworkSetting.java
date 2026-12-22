package run.halo.authconnect.config;

import lombok.Data;

/** Plugin setting values of outbound HTTP client and proxy. */
@Data
public class NetworkSetting {

    private boolean proxyEnabled = false;

    private String proxyHost;

    private int proxyPort = 7890;

    private String proxyUsername;

    /** Name of the Halo Secret resource that stores the proxy password value. */
    private String proxyPassword;

    private int connectTimeoutMs = 10000;

    private int responseTimeoutMs = 15000;

    private int maxResponseHeaderBytes = 65536;
}
