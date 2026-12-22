package run.halo.authconnect.provider;

import run.halo.authconnect.config.ProviderConfig;

/** Parameters required to build a provider authorization URL. */
public record AuthorizeContext(ProviderConfig config, String redirectUri, String state) {}
