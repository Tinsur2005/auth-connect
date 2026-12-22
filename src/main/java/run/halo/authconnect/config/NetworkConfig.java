package run.halo.authconnect.config;

/** Resolved runtime configuration of outbound network. The proxy password is never included in {@link #toString()}. */
public record NetworkConfig(
        boolean proxyEnabled,
        String proxyHost,
        int proxyPort,
        String proxyUsername,
        String proxyPassword,
        int connectTimeoutMs,
        int responseTimeoutMs,
        int maxResponseHeaderBytes) {

    @Override
    public String toString() {
        return "NetworkConfig[proxyEnabled=" + proxyEnabled
                + ", proxyHost=" + proxyHost
                + ", proxyPort=" + proxyPort
                + ", proxyUsername=" + proxyUsername
                + ", proxyPassword=" + (proxyPassword == null ? null : "***")
                + ", connectTimeoutMs=" + connectTimeoutMs
                + ", responseTimeoutMs=" + responseTimeoutMs
                + ", maxResponseHeaderBytes=" + maxResponseHeaderBytes + "]";
    }
}
