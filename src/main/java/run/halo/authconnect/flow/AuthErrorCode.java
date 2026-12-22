package run.halo.authconnect.flow;

import org.springframework.http.HttpStatus;

/**
 * User-facing error codes of the third-party login flow. Messages are static and never contain upstream error bodies,
 * tokens or secrets.
 */
public enum AuthErrorCode {
    UNKNOWN_PROVIDER(HttpStatus.NOT_FOUND, "不支持的登录方式", "未找到对应的第三方登录方式，请返回重试。"),
    INVALID_REQUEST(HttpStatus.BAD_REQUEST, "请求参数无效", "请求参数无效，请返回重试。"),
    STATE_INVALID(HttpStatus.BAD_REQUEST, "授权请求校验失败", "授权请求校验失败或已失效，请返回重新发起。"),
    STATE_EXPIRED(HttpStatus.BAD_REQUEST, "授权请求已过期", "授权请求已过期，请返回重新发起。"),
    LOGIN_WHILE_AUTHENTICATED(HttpStatus.BAD_REQUEST, "当前已登录", "你已登录账号，如需绑定第三方账号请前往个人中心「认证方式」操作。"),
    BIND_REQUIRES_LOGIN(HttpStatus.UNAUTHORIZED, "请先登录", "绑定第三方账号前需要先登录 Halo 账号。"),
    BIND_USER_MISMATCH(HttpStatus.FORBIDDEN, "绑定校验失败", "当前登录账号与发起绑定的账号不一致，请返回个人中心重新发起绑定。"),
    PROVIDER_DISABLED(HttpStatus.FORBIDDEN, "登录方式未启用", "该第三方登录方式当前未启用，请联系站点管理员。"),
    NOT_CONFIGURED(HttpStatus.SERVICE_UNAVAILABLE, "登录方式未配置", "该第三方登录方式尚未配置完整，请联系站点管理员检查插件设置。"),
    CALLBACK_INVALID(HttpStatus.BAD_REQUEST, "回调地址配置无效", "该第三方登录的回调地址配置不合法或与其他登录方式冲突，请联系站点管理员检查插件设置。"),
    UPSTREAM_DENIED(HttpStatus.BAD_REQUEST, "已取消授权", "你在第三方平台取消了授权或拒绝了请求，未完成登录。"),
    UPSTREAM_ERROR(HttpStatus.BAD_GATEWAY, "第三方登录失败", "与第三方平台通信失败，请稍后重试。"),
    BIND_OTHER_ACCOUNT(HttpStatus.CONFLICT, "无法绑定", "该第三方账号已绑定其他 Halo 账号，无法绑定到当前账号。"),
    BIND_SAME_PROVIDER_OTHER(HttpStatus.CONFLICT, "无法绑定", "当前账号已绑定该平台的另一个第三方账号，请先解绑后再绑定。"),
    RATE_LIMITED(HttpStatus.TOO_MANY_REQUESTS, "操作过于频繁", "请求过于频繁，请稍后再试。");

    private final HttpStatus status;

    private final String title;

    private final String message;

    AuthErrorCode(HttpStatus status, String title, String message) {
        this.status = status;
        this.title = title;
        this.message = message;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getTitle() {
        return title;
    }

    public String getMessage() {
        return message;
    }
}
