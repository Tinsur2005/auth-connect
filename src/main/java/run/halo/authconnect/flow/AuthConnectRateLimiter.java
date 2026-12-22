package run.halo.authconnect.flow;

import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/** Lightweight fixed-window rate limiter for authorization start and callback endpoints. */
@Component
public class AuthConnectRateLimiter {

    private static final long WINDOW_MILLIS = 60_000L;

    private static final int MAX_KEYS = 10_000;

    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();

    public boolean tryAcquire(String key, int limit) {
        var now = System.currentTimeMillis();
        var window = windows.compute(key, (ignored, current) -> {
            if (current == null || now - current.windowStart >= WINDOW_MILLIS) {
                return new Window(now, 1);
            }
            return new Window(current.windowStart, current.count + 1);
        });
        if (windows.size() > MAX_KEYS) {
            windows.entrySet().removeIf(entry -> now - entry.getValue().windowStart >= WINDOW_MILLIS);
        }
        return window.count <= limit;
    }

    public void clear() {
        windows.clear();
    }

    private record Window(long windowStart, int count) {}
}
