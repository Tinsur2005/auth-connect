# Gitee 第三方登录配置教程

本教程说明如何在 Gitee 创建第三方应用，并在 Halo 插件 AuthConnect 中完成 Gitee 登录配置。配置完成后，登录页会出现 Gitee 登录入口，已登录用户也可以在个人中心绑定 Gitee 账号。

## 一、配置前准备

1. 已在 Halo 控制台安装并启用 AuthConnect 插件。
2. 拥有一个可用的 Halo 站点域名，并已通过 HTTPS 访问，例如 `https://www.example.com`。
3. Halo 的外部访问地址与实际访问域名一致。插件会用「外部访问地址 + 回调路径」生成 `redirect_uri`，该值必须与 Gitee 后台登记的回调地址完全一致。
4. Gitee 登录会用到两个默认参数：

| 配置项 | 默认值 |
| --- | --- |
| 默认回调路径 | `/login/oauth2/code/gitee` |
| 默认 Scope | `user_info` |

## 二、在 Gitee 创建第三方应用

1. 登录 Gitee，点击右上角头像，依次进入 **设置 → 安全设置 → 第三方应用**，点击 **创建应用**（或直接访问 `https://gitee.com/oauth/applications/new`）。
2. 按以下说明填写表单：

| 字段 | 填写内容 | 说明 |
| --- | --- | --- |
| 应用名称 | 例如 `Halo Blog Login` | 授权页展示给用户的应用名称，可自行命名 |
| 应用描述 | 可选 | 应用用途描述 |
| 应用主页 | `https://www.example.com` | 填写你的 Halo 站点首页地址 |
| 应用回调地址 | `https://www.example.com/login/oauth2/code/gitee` | 必须与 Halo 生成的完整回调地址完全一致 |
| 权限 / Scope | 至少包含 `user_info` | 用于读取 Gitee 用户基本信息（昵称、头像、登录名等） |

3. 提交创建后，在应用详情页记录 **Client ID** 和 **Client Secret**。
4. 如果页面提供重置 Client Secret 的操作，重置后旧密钥立即失效，需要同步更新 Halo 中的配置。

> 注意事项：
>
> 1. 应用回调地址必须使用与站点一致的协议和域名，末尾不要多加 `/`、查询参数或空格。
> 2. 如果后续修改了 Halo 域名或自定义回调地址，必须同步修改 Gitee 应用的「应用回调地址」。
> 3. 权限中必须包含 `user_info`，否则授权后无法获取用户信息，登录会失败。

## 三、在 Halo 中填写插件配置

1. 进入 Halo 控制台，依次打开 **插件 → AuthConnect → 设置**。
2. 找到 **Gitee 登录配置** 分组，按下表填写：

| 字段 | 填写内容 | 说明 |
| --- | --- | --- |
| Client ID | 第二步记录的 Client ID | Gitee 第三方应用的 Client ID |
| Client Secret | 第二步记录的 Client Secret | 通过 Halo Secret 保存，密钥字段名为 `clientSecret` |
| 回调地址 | 留空即可 | 留空时使用默认路径 `/login/oauth2/code/gitee` |
| Scope | 留空即可 | 留空时使用默认值 `user_info` |

3. 填写 Client Secret 时，按界面提示选择已有 Secret 或新建 Secret，并确保该 Secret 中键名为 `clientSecret`，值为 Gitee 的 Client Secret。
4. 如果 **出站网络与代理** 中开启了 HTTP 代理，请注意该代理是全局配置，GitHub、Gitee、QQ 的出站请求都会经过代理。启用前请确认代理可以正常访问 `gitee.com`；如果不需要代理，保持关闭即可。
5. 点击保存。配置保存后无需重启插件即可生效。

> 提示：如果 Gitee 后台登记的是完整的回调地址 `https://www.example.com/login/oauth2/code/gitee`，插件中的「回调地址」可以留空；也可以填写同源完整地址或 `/login/oauth2/code/gitee`，但最终解析出的地址必须与 Gitee 后台完全一致。自定义回调地址时，不要占用 `/login`、`/uc`、`/console`、`/apis/**` 等 Halo 保留路径，也不能与 GitHub、QQ 的回调路径重复。

## 四、启用 Gitee 登录

1. 进入 Halo 控制台 **用户 → 身份认证**。
2. 找到 **Gitee**，确认其处于启用状态，可按需调整排序。
3. 未启用的平台即使直接访问 `/oauth/authorization/gitee` 也会被拒绝。

## 五、验证配置

1. 打开无痕窗口访问 `https://www.example.com/login`，登录页应显示 Gitee 登录按钮及 Gitee 图标。
2. 点击 Gitee 登录，应跳转到 Gitee 授权页；授权后回到 Halo 完成首次登录或绑定流程。
3. 已登录状态下进入个人中心 **身份认证** 页面，点击 Gitee 的绑定按钮完成绑定；绑定成功后该行会显示 Gitee 账号头像和昵称，并出现解绑按钮。
4. 退出登录后再次使用 Gitee 登录，应能直接登录到已绑定的 Halo 账号。

## 六、常见问题

| 现象 | 可能原因与处理方式 |
| --- | --- |
| Gitee 授权页提示回调地址无效或 `redirect_uri` 不匹配 | Gitee 后台的「应用回调地址」与插件实际使用的回调地址不一致。检查协议、域名、端口、路径是否完全一致，并确认 Halo 外部访问地址正确 |
| 登录页提示「未配置」 | Client ID 未填写、Secret 资源不存在、`clientSecret` 键为空，或插件设置未保存 |
| 授权后提示与第三方平台通信失败 | 检查 Gitee 应用权限是否包含 `user_info`；检查 Client Secret 是否正确；检查服务器能否访问 `gitee.com` 与 `gitee.com/api/v5`；如果开启了全局代理，确认代理可访问 Gitee |
| 登录后没有自动填入邮箱 | 插件不会导入 Gitee 邮箱，首次登录或注册时请在 Halo 页面手动填写邮箱 |
| 提示该 Gitee 账号已绑定其他 Halo 账号 | 一个 Gitee 身份只能绑定一个 Halo 账号。请先在原账号解绑，或改用其他 Gitee 账号 |
| 提示当前账号已绑定该平台的其他账号 | 当前 Halo 账号已绑定另一个 Gitee 身份，请先在个人中心解绑后再绑定 |
| 重置 Client Secret 后无法登录 | 在 Gitee 重置 Client Secret 后，需要同步更新 Halo 中对应 Secret 资源的 `clientSecret` 字段值 |
| 登录页没有 Gitee 按钮 | 检查 Gitee 的 AuthProvider 是否启用、插件配置是否完整、浏览器是否使用了旧缓存 |