# AuthConnect — Halo 第三方登录插件

AuthConnect 通过各平台官方 OAuth 2.0 API，为 Halo 提供 GitHub、Gitee、QQ 第三方登录能力，同时内置基于 WebAuthn/FIDO2 的通行密钥（Passkey）注册与无密码登录能力。插件复用 Halo 内置的登录页与个人中心，不修改核心代码，不新增数据库表，并预留 Provider SPI 以便后续接入其他平台。

## 一、功能概览

1. 登录页自动展示已启用的第三方登录入口，支持首次登录自动创建本地账号，或绑定至当前登录账号。
2. 已登录用户可在个人中心「身份认证」中绑定、解绑第三方账号。
3. 支持为每个平台单独配置 Client ID、Client Secret（Halo Secret）、回调地址与 Scope。
4. 支持 HTTP 出站代理（默认关闭），便于访问 GitHub 等境外平台。
5. 支持通行密钥（Passkey）无密码登录：已登录用户可为当前账号添加、重命名、删除通行密钥；登录页「其他登录方式」中提供通行密钥入口，点击后与「账号密码登录」「邮箱验证码登录」一样通过 `/login?method=passkey` 切换到通行密钥登录表单，输入单个用户名并将主按钮切换为「使用通行密钥登录」，同时在下方「其他登录方式」中显示其余两种登录方式；页面与接口独立于主题用户中心，适配重写过用户中心的主题。
6. 目标 Halo 版本：`>= 2.23.0`（基于 Halo 2.28.x 依赖构建，建议在 2.23.x 与 2.28.x 分别验证）。

## 二、默认回调地址

| 平台 | Provider ID | 默认回调路径 | 默认 Scope |
| --- | --- | --- | --- |
| GitHub | `github` | `/login/oauth2/code/github` | `read:user user:email` |
| Gitee | `gitee` | `/login/oauth2/code/gitee` | `user_info` |
| QQ | `qq` | `/oauth/qq/callback` | `get_user_info` |

回调地址留空时使用默认值。也可以填写自定义值：

1. 以 `/` 开头的站内路径，例如 `/auth/qq/return`。
2. 或与 Halo 站点外部访问地址同源的完整 `http(s)` 地址，例如 `https://blog.example.com/auth/qq/return`。

注意：

1. 自定义路径不得占用 Halo 保留路径（如 `/login`、`/logout`、`/signup`、`/uc`、`/console`、`/api/**`、`/apis/**`、`/oauth/authorization/**` 等），且多个平台不能使用同一回调路径。
2. 使用自定义回调地址时，必须同步在第三方平台后台登记完全一致的地址。
3. QQ 默认回调为 `/oauth/qq/callback`，修改后需同步更新 QQ 互联后台的「回调地址」配置。

## 三、安装与构建

> 本项目遵循「由使用者在本地构建、启动并验证」的约定，仓库内未附带已打包的 jar。

1. 使用 JDK 21，在项目根目录执行 `./gradlew build` 生成插件 jar（Windows 使用 `gradlew.bat build`）。
2. 将 `build/libs/plugin-auth-connect-*.jar` 上传到 Halo 控制台「插件」页面安装并启用。
3. 插件启停不会删除 Halo 中的用户、UserConnection、插件配置与 Secret 数据。

## 四、配置步骤

### 4.1 在第三方平台创建应用

1. GitHub：进入 GitHub Settings → Developer settings → OAuth Apps → New OAuth App，Authorization callback URL 填写 `https://<你的域名>/login/oauth2/code/github`（或自定义地址），记录 Client ID 与 Client Secret。
2. Gitee：进入 Gitee 设置 → 安全设置 → 第三方应用 → 创建应用，回调地址填写 `https://<你的域名>/login/oauth2/code/gitee`（或自定义地址），记录 Client ID 与 Client Secret。
3. QQ：在 QQ 互联创建「互联网站应用」并完成审核，网站回调域与登记的回调地址需与插件配置一致（默认 `https://<你的域名>/oauth/qq/callback`），记录 APP ID 与 APP Key。

### 4.2 在 Halo 中填配置

1. 进入 Halo 控制台「插件」→ AuthConnect →「设置」。
2. 在「GitHub 登录配置」「Gitee 登录配置」「QQ 登录配置」中分别填写 Client ID（QQ 为 APP ID）、Client Secret、回调地址、Scope。
3. Client Secret（QQ 为 App Key）使用 `$formkit: secret` 字段保存：界面会创建/选择一个 Halo `Secret` 资源，密钥字段名为 `clientSecret`，请把平台密钥写入该字段。
4. 如所在网络需要访问境外平台（例如 GitHub），在「出站网络与代理」中开启 HTTP 代理并填写代理主机、端口；需要认证时填写代理用户名，并选择保存了代理密码的 Secret（密钥字段名 `proxyPassword`）。
5. 保存设置后生效。配置缺失、Secret 不存在或密钥为空时，对应平台不会发起授权，而是提示「未配置」。

### 4.3 启用、排序与展示

1. 进入 Halo 控制台「用户」→「身份认证」，启用需要展示的平台，并可按需调整排序。
2. 启用后，未登录用户访问 `/login` 页面即可看到对应的第三方登录按钮。
3. 未启用的平台即使直接访问 `/oauth/authorization/{providerId}` 也会被拒绝。
4. 通行密钥（`passkey`）默认未启用，需要在「身份认证」中启用后才会显示在登录页；启用后用户中心「身份认证」中也会出现「通行密钥」管理入口。

### 4.4 通行密钥（Passkey）配置与使用

1. 进入 Halo 控制台「插件」→ AuthConnect →「设置」→「通行密钥（Passkey）配置」：
   - 「启用通行密钥登录」：默认开启，关闭后无法使用通行密钥登录或添加新通行密钥。
   - 「RP ID（依赖方标识）」：通常留空，自动使用当前站点域名。
   - 「RP 名称」：浏览器或系统通行密钥弹窗中显示的名称，留空使用 `Halo`。
2. 站点必须通过 **HTTPS** 访问（`http://localhost` 或 `http://127.0.0.1` 本地调试除外），且需要使用域名访问，不能使用 IP 地址。
3. 如果同时使用主域名和 `www` 子域名，可将 RP ID 填写为主域名（例如 `tinsur.cn`）；当前访问域名必须与该 RP ID 一致或为其子域名。
4. 已登录用户访问 `/login/passkey/account`（或在个人中心「身份认证」中点击「通行密钥」）进入通行密钥管理页，可为当前账号添加、重命名、删除通行密钥。每个账号最多添加 10 个。
5. 未登录用户在登录页的「其他登录方式」中点击「通行密钥」后，与账号密码登录、邮箱验证码登录使用同一套切换逻辑：跳转到 `/login?method=passkey`，主表单切换为单个「用户名」输入框，主登录按钮文字变为「使用通行密钥登录」，下方「其他登录方式」自动显示其余两种登录方式（邮箱验证码登录、账号密码登录），不再出现通行密钥自身入口；用户名可留空（由系统提示选择该设备上保存的通行密钥），也可填写用户名以缩小可选范围。也可直接访问 `/login/passkey` 作为兼容入口。
6. 添加成功后私钥仅保存在用户设备中，服务器只保存 WebAuthn 凭据公钥、签名计数器与设备名称。删除最后一个通行密钥不会影响密码或其他登录方式。
7. 通行密钥的 RP ID 需与注册时保持一致，修改站点外部访问地址或 RP ID 后，原有通行密钥可能无法继续登录，需要重新添加。

## 五、登录、绑定与解绑规则

### 5.1 首次登录

1. 用户点击登录页的第三方登录按钮，跳转平台授权。
2. 授权成功后，若该第三方身份尚未绑定任何 Halo 账号，则进入 Halo 首次登录注册流程（设置用户名、邮箱等）。
3. Halo 会为登录名候选自动处理非法用户名；仅 GitHub 已验证的主邮箱会被导入，Gitee 与 QQ 不导入邮箱。
4. 已登录状态下再次访问登录发起地址会被拒绝并提示已登录。

### 5.2 已登录用户绑定

1. 已登录用户可在个人中心绑定第三方账号；未登录访问绑定入口会先跳转登录页，登录成功后自动回到绑定流程。
2. 发起绑定的用户与回调时的当前登录用户必须一致，否则拒绝。
3. 冲突规则：
   - 该第三方身份已绑定到当前账号：提示已绑定，不重复写入。
   - 该第三方身份已绑定到其他账号：拒绝并提示已绑定其他账号。
   - 当前账号已绑定该平台的另一个第三方身份：拒绝，请先解绑。
4. 绑定成功后保持当前账号登录状态不变，不切换账号。

### 5.3 解绑

在个人中心「身份认证」中点击解绑，复用 Halo 核心的解绑能力。

### 5.4 通行密钥登录与安全

1. 未登录用户在登录页「其他登录方式」中点击「通行密钥」，页面按 Halo 原生登录方式切换逻辑打开 `/login?method=passkey`，主表单为用户名输入与「使用通行密钥登录」按钮，点击后调用系统 WebAuthn 验证，建立 Halo 会话后跳转到 `/uc`；直接访问 `/login/passkey` 也可使用通行密钥登录。
2. 每次注册或登录都会生成随机 challenge，保存在服务端 WebSession 中，5 分钟内有效且只消费一次；校验失败后需重新发起。
3. 登录时会校验 challenge、来源 Origin、RP ID、签名、用户存在性与账号状态；删除或禁用账号无法通过通行密钥登录。
4. 通行密钥弹窗验证由浏览器与操作系统完成，站点不接触、不保存用户私钥。

## 六、安全设计

1. 所有配置中的密钥（Client Secret、App Key、代理密码）均通过 Halo Secret 保存，不落入插件 ConfigMap，配置对象日志输出隐藏敏感值。
2. 授权请求使用随机 state，保存在服务端 WebSession 中并设置 10 分钟有效期，单会话最多保留 5 个待完成流程；回调时一次性消费并校验平台与回调路径，换取 Token 必须使用发起时记录的 redirect_uri。
3. 回调地址执行格式、保留路径、同源与冲突校验，不合法或冲突时拒绝发起。
4. 发起授权与回调接口按 IP 进行限流（发起 20 次/分钟，回调 30 次/分钟）。
5. 所有出站请求走响应式 WebClient，设置连接/响应超时、响应头与响应体上限，不自动跟随重定向。
6. 配置缺失、Secret 缺失、平台状态读取失败时默认拒绝（fail closed）。
7. 日志不记录 token、secret、authorization code 或带 access_token 的 URL。
8. 通行密钥仅保存 WebAuthn attestation 公钥信息与签名计数器，不保存任何可导出私钥；注册、登录和凭据管理接口均执行 CSRF、登录态、归属校验与限流保护。

## 七、扩展新平台

实现 `run.halo.authconnect.provider.ThirdPartyAuthProvider` 接口并注册为 Spring Bean，同时在 `extensions/auth-provider.yaml` 增加对应的 `AuthProvider` 资源、在 `extensions/setting.yaml` 增加配置分组，并在 `AuthConnectSettings` 中登记默认回调路径与默认 Scope 即可。授权发起与回调路由由插件统一处理。

## 八、测试与验收清单

1. 单元测试：`./gradlew test`（覆盖回调地址解析、Provider 支持逻辑、插件生命周期、通行密钥配置校验与页面渲染）。
2. 三个平台分别完成：登录页展示 → 授权 → 首次登录注册 → 个人中心绑定 → 解绑。
3. 异常场景：平台未启用、配置缺失、回调地址非法或冲突、回调取消授权（error 参数）、state 过期或无效、重复绑定、绑定他人已占用身份。
4. 开启代理后验证 GitHub 出站正常，关闭代理后验证直连。
5. 通行密钥：启用 AuthProvider → 登录后在 `/login/passkey/account` 添加通行密钥 → 退出登录 → 在登录页「其他登录方式」点击「通行密钥」确认切换到 `/login?method=passkey`，主表单变为单个用户名输入框、主按钮变为「使用通行密钥登录」，下方「其他登录方式」显示邮箱验证码登录与账号密码登录并完成登录 → 重命名/删除通行密钥。

## 九、开发说明

1. 技术栈：Java 21、Spring WebFlux、Halo Plugin API（BOM 2.28.0）、Gradle 9.4。
2. 主要代码结构：
   - `config`：插件设置读取、Secret 解析、出站 WebClient 构建。
   - `provider`：平台 SPI 与 GitHub、Gitee、QQ 实现。
   - `flow`：授权状态、回调路由与地址解析、限流、安全过滤器、页面渲染。
   - `passkey`：WebAuthn4J 通行密钥注册/认证服务、Challenge 存储、凭据 Extension 仓储、独立登录与管理页面。
3. 本项目不涉及数据库变更，无需执行 SQL 脚本。