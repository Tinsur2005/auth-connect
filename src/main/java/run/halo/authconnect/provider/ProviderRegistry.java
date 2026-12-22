package run.halo.authconnect.provider;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.springframework.stereotype.Component;

/** Registry of all available third-party auth providers, keyed by provider id. */
@Component
public class ProviderRegistry {

    private final Map<String, ThirdPartyAuthProvider> providers;

    public ProviderRegistry(List<ThirdPartyAuthProvider> providers) {
        Map<String, ThirdPartyAuthProvider> byId = new LinkedHashMap<>();
        for (ThirdPartyAuthProvider provider : providers) {
            var previous = byId.put(provider.id(), provider);
            if (previous != null) {
                throw new IllegalStateException("Duplicate third-party auth provider id: " + provider.id());
            }
        }
        this.providers = Collections.unmodifiableMap(byId);
    }

    public Optional<ThirdPartyAuthProvider> find(String providerId) {
        return Optional.ofNullable(providers.get(providerId));
    }

    public List<ThirdPartyAuthProvider> all() {
        return List.copyOf(providers.values());
    }

    public Set<String> ids() {
        return providers.keySet();
    }
}
