# GitHub 第三方登录配置教程

本教程说明如何在 GitHub 创建 OAuth App，并在 Halo 插件 AuthConnect 中完成 GitHub 登录配置。配置完成后，登录页会出现 GitHub 登录入口，已登录用户也可以在个人中心绑定 GitHub 账号。

## 一、配置前准备

1. 已在 Halo 控制台安装并启用 AuthConnect 插件。
2. 拥有一个可用的 Halo 站点域名，并已通过 HTTPS 访问，例如 `https://www.example.com`。
3. Halo 的外部访问地址与实际访问域名一致。插件会用「外部访问地址 + 回调路径」生成 `redirect_uri`，该值必须与 GitHub 后台登记的回调地址完全一致。
4. GitHub 登录会用到两个默认参数：

| 配置项 | 默认值 |
| --- | --- |
| 默认回调路径 | `/login/oauth2/code/github` |
| 默认 Scope | `read:user user:email` |

## 二、在 GitHub 创建 OAuth App

1. 登录 GitHub，点击右上角头像，依次进入 **Settings → Developer settings → OAuth Apps**。
2. 点击 **New OAuth App**（或直接访问 `https://github.com/settings/applications/new`）。
3. 按以下说明填写表单：

| 字段 | 填写内容 | 说明 |
| --- | --- | --- |
| Application name | 例如 `Halo Blog Login` | 授权页展示给用户的应用名称，可自行命名 |
| Homepage URL | `https://www.example.com` | 填写你的 Halo 站点首页地址 |
| Application description | 可选 | 应用描述 |
| Authorization callback URL | `https://www.example.com/login/oauth2/code/github` | 必须与 Halo 生成的完整回调地址完全一致 |

4. 点击 **Register application** 完成创建。
5. 在应用详情页记录 **Client ID**。
6. 点击 **Generate a new client secret** 生成 **Client Secret**，并立即复制保存。Client Secret 只显示一次，离开页面后无法再次查看。

> 注意事项：
>
> 1. GitHub OAuth App 只支持登记一个 Authorization callback URL。如果同一套 Halo 需要对应多个域名，请为每个域名分别创建 OAuth App。
> 2. 回调地址必须使用与站点一致的协议和域名，末尾不要多加 `/`、查询参数或空格。
> 3. 如果后续修改了 Halo 域名或自定义回调地址，必须同步修改 GitHub 的 Authorization callback URL。

## 三、在 Halo 中填写插件配置

1. 进入 Halo 控制台，依次打开 **插件 → AuthConnect → 设置**。
2. 找到 **GitHub 登录配置** 分组，按下表填写：

| 字段 | 填写内容 | 说明 |
| --- | --- | --- |
| Client ID | 第二步记录的 Client ID | GitHub OAuth App 的应用 ID |
| Client Secret | 第二步记录的 Client Secret | 通过 Halo Secret 保存，密钥字段名为 `clientSecret` |
| 回调地址 | 留空即可 | 留空时使用默认路径 `/login/oauth2/code/github` |
| Scope | 留空即可 | 留空时使用默认值 `read:user user:email`，多个 Scope 用空格分隔 |

3. 填写 Client Secret 时，按界面提示选择已有 Secret 或新建 Secret，并确保该 Secret 中键名为 `clientSecret`，值为 GitHub 的 Client Secret。
4. 如果 Halo 服务器无法直接访问 `github.com`，在 **出站网络与代理** 分组中开启 **启用 HTTP 代理**，填写代理主机、代理端口；代理需要认证时填写代理用户名，并选择保存了代理密码的 Secret（密钥字段名为 `proxyPassword`）。
5. 点击保存。配置保存后无需重启插件即可生效。

> 提示：如果 GitHub 后台登记的是完整的回调地址 `https://www.example.com/login/oauth2/code/github`，插件中的「回调地址」可以留空；也可以填写同源完整地址或 `/login/oauth2/code/github`，但最终解析出的地址必须与 GitHub 后台完全一致。自定义回调地址时，不要占用 `/login`、`/uc`、`/console`、`/apis/**` 等 Halo 保留路径，也不能与 Gitee、QQ 的回调路径重复。

## 四、启用 GitHub 登录

1. 进入 Halo 控制台 **用户 → 身份认证**。
2. 找到 **GitHub**，确认其处于启用状态，可按需调整排序。
3. 未启用的平台即使直接访问 `/oauth/authorization/github` 也会被拒绝。

## 五、验证配置

1. 打开无痕窗口访问 `https://www.example.com/login`，登录页应显示 GitHub 登录按钮及 GitHub 图标。
2. 点击 GitHub 登录，应跳转到 GitHub 授权页；授权后回到 Halo 完成首次登录或绑定流程。
3. 已登录状态下进入个人中心 **身份认证** 页面，点击 GitHub 的绑定按钮完成绑定；绑定成功后该行会显示 GitHub 账号头像和昵称，并出现解绑按钮。
4. 退出登录后再次使用 GitHub 登录，应能直接登录到已绑定的 Halo 账号。

## 六、常见问题

| 现象 | 可能原因与处理方式 |
| --- | --- |
| GitHub 授权页提示 `redirect_uri_mismatch` | GitHub 后台的 Authorization callback URL 与插件实际使用的回调地址不一致。检查协议、域名、端口、路径是否完全一致，并确认 Halo 外部访问地址正确 |
| 登录页提示「未配置」 | Client ID 未填写、Secret 资源不存在、`clientSecret` 键为空，或插件设置未保存 |
| 跳转 GitHub 超时或失败 | 服务器无法访问 GitHub，或访问者浏览器无法访问 GitHub。服务器出站问题请配置「出站网络与代理」，并确认代理可访问 `github.com` 与 `api.github.com` |
| 没有自动导入 GitHub 邮箱 | 仅当 GitHub 主邮箱已验证，且 Scope 包含 `user:email` 时才会导入邮箱；检查 Scope 是否被改成了不包含 `user:email` 的值 |
| 提示该 GitHub 账号已绑定其他 Halo 账号 | 一个 GitHub 身份只能绑定一个 Halo 账号。请先在原账号解绑，或改用其他 GitHub 账号 |
| 提示当前账号已绑定该平台的其他账号 | 当前 Halo 账号已绑定另一个 GitHub 身份，请先在个人中心解绑后再绑定 |
| 更换 Client Secret 后无法登录 | 在 GitHub 重新生成 Client Secret 后，需要同步更新 Halo 中对应 Secret 资源的 `clientSecret` 字段值 |
| 登录页没有 GitHub 按钮 | 检查 GitHub 的 AuthProvider 是否启用、插件配置是否完整、浏览器是否使用了旧缓存 |