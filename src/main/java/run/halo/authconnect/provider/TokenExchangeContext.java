package run.halo.authconnect.provider;

import run.halo.authconnect.config.OutboundClient;
import run.halo.authconnect.config.ProviderConfig;

/** Parameters required to exchange an authorization code for a provider user identity. */
public record TokenExchangeContext(ProviderConfig config, String redirectUri, String code, OutboundClient outbound) {}
