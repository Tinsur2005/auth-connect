package run.halo.authconnect.flow;

import java.nio.charset.StandardCharsets;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/** Renders self-contained result pages for third-party login and binding flows. */
@Component
public class AuthPageRenderer {

    public Mono<Void> renderError(ServerWebExchange exchange, AuthErrorCode code, boolean backToUserCenter) {
        var link = backToUserCenter ? "/uc" : "/login";
        var linkText = backToUserCenter ? "返回个人中心" : "返回登录";
        return render(exchange, code.getStatus(), code.getTitle(), code.getMessage(), link, linkText);
    }

    public Mono<Void> renderMessage(
            ServerWebExchange exchange,
            HttpStatus status,
            String title,
            String message,
            String linkHref,
            String linkText) {
        return render(exchange, status, title, message, linkHref, linkText);
    }

    private Mono<Void> render(
            ServerWebExchange exchange,
            HttpStatus status,
            String title,
            String message,
            String linkHref,
            String linkText) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        var html = """
                <!DOCTYPE html>
                <html lang="zh-CN">
                <head>
                  <meta charset="UTF-8">
                  <meta name="viewport" content="width=device-width, initial-scale=1.0">
                  <title>%s</title>
                  <style>
                    :root { color-scheme: light dark; }
                    body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
                      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
                      background: Canvas; color: CanvasText; }
                    .card { width: min(92vw, 420px); padding: 32px; border-radius: 14px; border: 1px solid color-mix(in srgb, CanvasText 14%%, transparent);
                      background: color-mix(in srgb, Canvas 92%%, CanvasText 8%%); box-shadow: 0 8px 30px color-mix(in srgb, CanvasText 10%%, transparent); }
                    h1 { margin: 0 0 12px; font-size: 20px; }
                    p { margin: 0 0 24px; line-height: 1.7; font-size: 14px; opacity: .82; }
                    a { display: inline-block; padding: 9px 18px; border-radius: 8px; background: #2563eb; color: #fff; text-decoration: none; font-size: 14px; }
                  </style>
                </head>
                <body>
                  <main class="card">
                    <h1>%s</h1>
                    <p>%s</p>
                    <a href="%s">%s</a>
                  </main>
                </body>
                </html>
                """.formatted(escape(title), escape(title), escape(message), escape(linkHref), escape(linkText));
        var bytes = html.getBytes(StandardCharsets.UTF_8);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
    }

    private static String escape(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
