package run.halo.authconnect.config;

import java.time.Duration;
import org.springframework.web.reactive.function.client.WebClient;

/** Bundles a WebClient configured from plugin network settings with the total request timeout. */
public record OutboundClient(WebClient webClient, Duration timeout) {}
