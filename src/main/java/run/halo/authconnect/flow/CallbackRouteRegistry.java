package run.halo.authconnect.flow;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import run.halo.app.plugin.PluginConfigUpdatedEvent;
import run.halo.authconnect.config.AuthConnectSettings;
import run.halo.authconnect.provider.ProviderRegistry;
import run.halo.authconnect.provider.ThirdPartyAuthProvider;

/**
 * Maintains the mapping from effective callback path to provider. The mapping is refreshed on plugin start and whenever
 * plugin configuration changes, so custom callback addresses take effect without restarting Halo.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class CallbackRouteRegistry {

    private final ProviderRegistry providers;

    private final AuthConnectSettings settings;

    private final CallbackUrlResolver resolver;

    private final AtomicReference<Disposable> refreshTask = new AtomicReference<>();

    private volatile Map<String, RouteEntry> routes = Map.of();

    private volatile boolean initialized = false;

    public record RouteEntry(String providerId, boolean valid, String reason) {}

    public record RouteSnapshot(Map<String, RouteEntry> routes, Map<String, RouteEntry> byProvider) {
        public boolean isValid(String providerId, String path) {
            var entry = routes.get(path);
            return entry != null && entry.valid() && providerId.equals(entry.providerId());
        }

        public Optional<RouteEntry> find(String path) {
            return Optional.ofNullable(routes.get(path));
        }
    }

    private record Resolved(String providerId, String path, String reason) {}

    public Mono<RouteSnapshot> snapshot() {
        return Flux.fromIterable(providers.all())
                .concatMap(provider -> settings.providerSetting(provider.id())
                        .map(setting -> toResolved(provider, setting))
                        .onErrorResume(error -> Mono.just(new Resolved(
                                provider.id(),
                                null,
                                "failed to read provider setting: "
                                        + error.getClass().getSimpleName()))))
                .collectList()
                .map(this::buildSnapshot)
                .doOnNext(this::applySnapshot);
    }

    private Resolved toResolved(ThirdPartyAuthProvider provider, run.halo.authconnect.config.ProviderSetting setting) {
        try {
            var path = resolver.resolvePath(provider, setting.getCallbackUrl());
            return new Resolved(provider.id(), path, null);
        } catch (AuthFlowException e) {
            log.warn("Invalid callback path configuration for provider [{}]: {}", provider.id(), e.getMessage());
            return new Resolved(provider.id(), null, e.getMessage());
        }
    }

    private RouteSnapshot buildSnapshot(List<Resolved> resolved) {
        Map<String, List<Resolved>> grouped = resolved.stream()
                .filter(item -> item.path() != null)
                .collect(Collectors.groupingBy(Resolved::path, LinkedHashMap::new, Collectors.toList()));
        Map<String, RouteEntry> routeMap = new LinkedHashMap<>();
        Map<String, RouteEntry> byProvider = new LinkedHashMap<>();
        grouped.forEach((path, list) -> {
            if (list.size() > 1) {
                log.warn(
                        "Duplicate callback path [{}] configured for providers {}",
                        path,
                        list.stream().map(Resolved::providerId).toList());
                routeMap.put(path, new RouteEntry(null, false, "duplicate callback path"));
                list.forEach(item ->
                        byProvider.put(item.providerId(), new RouteEntry(null, false, "duplicate callback path")));
            } else {
                var item = list.get(0);
                routeMap.put(path, new RouteEntry(item.providerId(), true, null));
                byProvider.put(item.providerId(), new RouteEntry(item.providerId(), true, null));
            }
        });
        for (var item : resolved) {
            if (item.path() == null) {
                byProvider.putIfAbsent(item.providerId(), new RouteEntry(null, false, item.reason()));
            }
        }
        return new RouteSnapshot(Map.copyOf(routeMap), Map.copyOf(byProvider));
    }

    private void applySnapshot(RouteSnapshot snapshot) {
        this.routes = snapshot.routes();
        this.initialized = true;
    }

    public Mono<Optional<RouteEntry>> match(String path) {
        if (initialized) {
            return Mono.just(Optional.ofNullable(routes.get(path)));
        }
        return snapshot().then(Mono.fromSupplier(() -> Optional.ofNullable(routes.get(path))));
    }

    public void start() {
        refresh();
    }

    private void refresh() {
        var previous = refreshTask.getAndSet(snapshot()
                .subscribe(
                        ignored -> {},
                        error -> log.warn(
                                "Failed to refresh callback route registry: {}",
                                error.getClass().getSimpleName())));
        if (previous != null) {
            previous.dispose();
        }
    }

    @EventListener
    public void onConfigUpdated(PluginConfigUpdatedEvent event) {
        refresh();
    }

    public void stop() {
        var task = refreshTask.getAndSet(null);
        if (task != null) {
            task.dispose();
        }
        routes = Map.of();
        initialized = false;
    }
}
