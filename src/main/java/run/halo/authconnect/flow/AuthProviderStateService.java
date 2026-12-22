package run.halo.authconnect.flow;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import run.halo.app.extension.ConfigMap;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.app.infra.SystemSetting;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads whether an AuthProvider is enabled in Halo's identity authentication settings. Any read or parse failure fails
 * closed.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AuthProviderStateService {

    private static final JsonMapper MAPPER = JsonMapper.shared();

    private final ReactiveExtensionClient client;

    public Mono<Boolean> isEnabled(String providerId) {
        return client.fetch(ConfigMap.class, SystemSetting.SYSTEM_CONFIG)
                .map(configMap -> enabledProviderNames(configMap).contains(providerId))
                .defaultIfEmpty(false)
                .onErrorResume(error -> {
                    log.warn(
                            "Failed to read auth provider states, fail closed: {}",
                            error.getClass().getSimpleName());
                    return Mono.just(false);
                });
    }

    private static Set<String> enabledProviderNames(ConfigMap configMap) {
        var data = configMap.getData();
        if (data == null) {
            return Set.of();
        }
        var json = data.get(SystemSetting.AuthProvider.GROUP);
        if (json == null || json.isBlank()) {
            return Set.of();
        }
        try {
            var states = MAPPER.readValue(json, AuthProviderStates.class);
            if (states.getStates() == null) {
                return Set.of();
            }
            return states.getStates().stream()
                    .filter(AuthProviderStateItem::isEnabled)
                    .map(AuthProviderStateItem::getName)
                    .filter(name -> name != null && !name.isBlank())
                    .collect(Collectors.toUnmodifiableSet());
        } catch (JacksonException e) {
            log.warn(
                    "Failed to parse auth provider states, fail closed: {}",
                    e.getClass().getSimpleName());
            return Set.of();
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class AuthProviderStates {
        private List<AuthProviderStateItem> states;

        public List<AuthProviderStateItem> getStates() {
            return states;
        }

        public void setStates(List<AuthProviderStateItem> states) {
            this.states = states;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class AuthProviderStateItem {
        private String name;
        private boolean enabled;

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }
    }
}
