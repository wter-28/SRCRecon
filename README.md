# SRCRecon · SRC 信息收集工具

基于 **Qt6 + C++17** 的多线程资产信息收集客户端，面向 SRC / 众测 / 授权渗透测试场景。
一次任务即可完成子域名、备案、端口、Web 指纹、目录、接口与敏感线索的批量收集；
所有结果按**证据强度**分级，支持按强度全局过滤，并可导出为 CSV / JSON。

核心设计只有一件事：**把"收集得多"变成"收集得准"**——降噪、分级、可过滤、可追溯。
界面默认深色主题（`视图 → 深色 / 浅色`，`Ctrl+Shift+D / L` 快速切换），长时间梳理资产不刺眼。

> **免责声明**：本工具仅供**已获得合法授权**的安全测试与 SRC 众测使用。
> 请勿对未授权目标发起任何扫描或探测，使用者需自行承担因违规使用产生的一切后果。

---

## 功能特性

| 模块 | 说明 |
| --- | --- |
| **站点画像体检** | 针对单个站点做一轮**完整初步分析**：连通性与重定向链、TLS 协议与证书（签发者 / 有效期 / 域名匹配 / 链校验 / SAN）、**12 项安全响应头**逐项评估、Cookie 属性审计、DNS 记录（A/AAAA/CNAME/MX/NS/TXT + SPF/DMARC）、OPTIONS 与 CORS、robots / sitemap / security.txt、页面画像（标题 / generator / 表单 / 登录入口 / 第三方资源 / 敏感关键字），输出 **0–100 安全配置评分与 A–E 等级**，结论按严重度排序并给出修复建议 |
| **子域名枚举** | 证书透明日志（crt.sh） + 字典 DNS 爆破，自动检测 DNS 泛解析并过滤污染结果 |
| **子域名接管检测** | 把每个子域名的 CNAME 链与 **50 余个易接管云服务**（GitHub Pages / S3 / Azure / Heroku / Netlify / Vercel / Surge 等）比对，再抓取页面确认资源是否**尚未被认领**，命中即代表他人可抢注并完全控制该域名 |
| **基础资产信息** | Whois 注册信息解析、ICP 备案查询（可配置接口）、IP 归属地 / ASN |
| **CDN / WAF 识别** | CNAME 链（DoH 解析）与响应头 / Cookie 签名判定 Cloudflare、Akamai、阿里云、腾讯云、网宿等 CDN/WAF；结合**已知 CDN 网段**评估置信度，对非边缘 IP 做 Host 头直连探测**源站候选**，并按 IP 聚合虚拟主机与端口 |
| **端口与服务扫描** | 支持 `common` / `1-1024` / `80,443,8000-8100` 三种端口表达式，按 IP 去重并发 TCP 探测并抓取 Banner 识别服务，命中 CDN 边缘的 IP 自动跳过并标注 |
| **Web 指纹识别** | 提取标题、Server、X-Powered-By，识别 Nginx / Tomcat / Spring Boot / WordPress / ThinkPHP / Shiro 等中间件与 CMS，附 **WAF 标注**与**版本漏洞线索（仅供参考）** |
| **接口 / 暴露面分析** | 探测并解析 **Swagger / OpenAPI** JSON 文档、Actuator 端点、`.git/.env` 等敏感文件，提取真实接口 URL；从表单与 JS 中提取**可测试参数**，输出未授权/配置泄露等风险；命中 **Git 泄露**时进一步解析 `.git/index` 还原**源码文件清单**、`.git/config` 提取**远程仓库地址** |
| **目录 / 敏感路径探测** | 内置**约 360 条**字典并发探测，覆盖源码泄露、备份文件、Actuator / Swagger 全量端点、云元数据、配置凭据、中间件后台等敏感路径；含**软 404 / 通配响应内容指纹过滤**，显著降低误报；命中后自动**二次探测**：源码 / 配置的备份副本（`.bak` `~` `.swp` `.zip`）与已发现目录的**下一层** |
| **爬虫与链接收集** | 广度优先抓取，提取链接、JS、表单等资产，并从页面/JS 中提取 **API 接口路径**、**API Key / Token / 密钥**、**SourceMap** 与 **邮箱 / 手机号 / 内网 IP 等信息泄露线索**；每条结果附**证据强度与置信度** |
| **CTF 初步侦查** | 面向 Web CTF 的快速信息收集，见下方[专项说明](#ctf-初步侦查) |

其他特性：

- **智能降噪**：自动剔除第三方统计 / 公共 CDN 域名、占位示例、模板变量（如 `${TOKEN}`）、静态资源与无效值，避免公共资产与假数据混入结果
- **证据强度分级**：每条线索标注**强度（高 / 中 / 低 / 信息）与置信度（0–100）**——确凿凭据（JWT / AWS Key / 私钥 / 数据库连接串）为高，SourceMap / 接口调用 / 内网信息为中，邮箱 / 普通接口字面量为低
- **全链路强度阈值**：「最低证据强度」是**全局开关**，收集、展示、导出三处口径一致——收集时过滤低强度线索，结果表实时隐藏低于阈值的行，CSV / JSON 导出同步应用
- **结果过滤栏**：按关键字 / 来源 / 风险等级（含 URL 强度）实时过滤，导出时同步应用过滤条件
- **优先级总览**：融合端口、Web 指纹、敏感路径、接口、CDN 源站等发现，按**危险级别与评分降序**排序，快速定位重点资产
- **跨模块智能串联**：子域名、端口、CDN 判定的发现通过共享状态传递给后续模块，Web 目标按存活服务自动扩展
- **多线程调度**：独立线程池 + 可配置并发数，UI 全程不卡顿；任务执行中可随时取消
- **演示模式**：一键切换为内置离线数据，无网络也能跑通完整流程
- **结果导出**：CSV（带 BOM，Excel 可直接打开）与 JSON，含优先级总览、CDN / 资产、接口 / 暴露面等分页
- **参数持久化**：字典路径、线程数、模块开关等通过 `QSettings` 记忆

---

## 子域名接管检测

比"多找到一个子域名"更值钱的，是找到一个**指向别人家、但资源还没被创建**的子域名。
这类记录一旦被抢注，攻击者就能在自己的账号下拿到该子域名下的完整内容控制权。

**判定流程**

1. 取每个主机的 **CNAME 链**（优先复用 CDN 模块结果，缺失时单独查询）
2. 从**链末端**往前匹配厂商后缀：末级 CNAME 才真正决定页面由谁托管
3. 命中后抓取 `https://` → `http://` 页面，用厂商**未认领特征串**确认资源状态
4. 按证据强度落级：

| 判定 | 强度 | 含义 |
|---|---|---|
| 页面命中厂商未认领文案（`There isn't a GitHub Pages site here`、`NoSuchBucket`、`No such app` …） | 高 | 资源确实未创建，可被抢注 |
| 页面返回 404 且无正常内容 | 中 | 疑似未认领，需人工确认 |
| 无固定文案的厂商（CloudFront / Vercel 等）且页面不可用 | 低 | 仅提示，正常接入不会误报 |

**覆盖的厂商**：GitHub Pages / GitLab Pages / Bitbucket、AWS S3 与静态站点 / Elastic Beanstalk /
CloudFront、Azure App Service / 云应用 / Blob / Traffic Manager、Heroku、Netlify、Vercel、
Cloudflare Pages / Workers、Surge.sh、Firebase、GCP Storage / Functions、DigitalOcean Spaces、
Render、Fly.io、Pantheon、Webflow、Shopify、Tumblr、Ghost、Zendesk、Statuspage、Unbounce、
Freshdesk、Read the Docs、ReadMe、ngrok 等 50 余个服务。

结果以「接管风险」类别汇入**总览**，评分高于普通高危路径（接管 = 域名失守），可直接看到
`子域名 → 厂商` 与完整 CNAME 链证据。

> 接管判定依赖厂商页面文案，厂商改版后需要同步特征串；判定为「中」的记录请人工复验后再处置。

---

## 站点画像（初步完整分析）

勾选「站点画像体检」后，工具先对目标做一次**体检式**的整体分析，再进入横向收集。
它回答的是"这个站现在处于什么安全状态"，而不是"还能找到多少条 URL"。

**连通性与传输层**

- 入口状态码、响应耗时 / 体积、Content-Type、最终地址与**重定向链**
- TLS 版本与套件（TLS 1.0/1.1 判为异常）、证书签发者、有效期与剩余天数、**域名匹配**、**链校验**（自签 / 缺中间证书）、证书 SAN 覆盖的旁站域名

**配置层**

- **12 项安全响应头**逐项判定：`CSP`、`HSTS`、`X-Frame-Options`、`X-Content-Type-Options`、`Referrer-Policy`、`Permissions-Policy` 等，缺失即按该头的风险级别扣分；取值不当（CSP 含 `unsafe-inline`、HSTS 缺 `max-age`、XFO 非 DENY/SAMEORIGIN）单独提示
- **版本泄露面**：`X-Powered-By`、`X-AspNet-Version`、`X-Generator`、`X-Runtime` 等逐条标注
- **Cookie 属性审计**：对每个 `Set-Cookie` 检查 `Secure` / `HttpOnly` / `SameSite`，会话类 Cookie 缺 `HttpOnly` 直接判中危
- **CORS**：`OPTIONS` 探测 `Access-Control-Allow-Origin` 是否为 `*` 或回显任意 Origin

**域名与内容层**

- DNS：A / AAAA / CNAME 链（5 跳）/ MX / NS / TXT，**SPF 与 DMARC** 策略评估，泛解析检测
- `robots.txt` 的 Disallow 条目（往往直接暴露后台 / 备份目录）、`sitemap.xml`、`.well-known/security.txt`
- 页面画像：标题、`meta generator`、语言与 viewport、表单数量与**登录入口**、第三方资源域名（供应链风险）、`api_key` / `token` / `debug` 等敏感字样

**评分与结论**

- 扣分规则：高危 −12 · 中危 −6 · 低危 −2，得分 0–100 对应 A–E 等级
- 表格按**严重度降序**排列，打开就能看到最该修的问题；每行附**修复建议**
- 结论同时汇入「总览」表（来源标记 `站点画像`），与端口 / 指纹 / 目录发现一起排序

> 评分是对**配置面**的量化，不等同于漏洞结论；它用于快速定位薄弱环节，仍需结合后续探测与人工验证。

---

## CTF 初步侦查

默认关闭的专用模块，勾选后对目标额外做一轮面向 Web CTF 的快速侦查。

**内容线索**

- 提取 HTML 注释、`<script>` 内的 JS 注释，含 `hint` / `flag` / `password` / `源码` / `备份` 等关键词的自动加权
- 匹配 **flag 特征**：`flag{}`、`ctf{}`、`DASCTF{}`、`NSSCTF{}`、`HGame{}` 等 15 种前缀，**含 base64 编码藏法**（解码后再匹配）
- 发现隐藏字段、页面标题、响应头（Server / X-Powered-By / 自定义 `X-*` / Set-Cookie）与 `Index of /` 目录列表
- 抓取页面引用的**同域 JS 文件**（最多 8 个）做二次分析

**敏感路径（78 条）**

| 类别 | 典型路径 |
| --- | --- |
| 版本控制 | `.git/HEAD`、`.git/index`、`.git/logs/HEAD`、`.svn/wc.db`、`.hg/requires`、`WEB-INF/web.xml` |
| 源码包 / 数据库 | `www.zip`、`www.tar.gz`、`source.zip`、`backup.tar.gz`、`db.sql`、`dump.sql` |
| 备份 / 临时文件 | `index.php.bak`、`index.php~`、`.index.php.swp`、`index.php.old`、`.DS_Store` |
| 配置 / 敏感 | `.env`、`.env.bak`、`config.php.bak`、`.bash_history`、`Dockerfile`、`composer.json` |
| 提示 / 入口 | `hint.txt`、`notice.txt`、`robots.txt`、`admin/`、`upload/`、`include/`、`conf/` |

**动态扩散与存在性判定**

- 自动解析 `robots.txt`（Disallow / Allow）与 `sitemap.xml`（同域 `<loc>`），把暴露的路径**追加探测**
- `401 / 403` 标注「存在但受限」——CTF 里这常常就是突破口；若站点对随机路径也返回 403（WAF / 全站鉴权），自动关闭该判定

**防误报**

- **软 404 双层判定**：随机路径作基准，内容完全一致，或「状态码相同 + 长度差 ≤5% + 前 256 字节相似度 ≥90%」即判为不存在
- **文件魔数 / 结构校验**：`.git/index`→`DIRC`、`.svn/wc.db`→`SQLite format 3`、`.zip`→`PK`、`.tar.gz`→gzip 魔数、`.sql`→含 `INSERT INTO` / `CREATE TABLE`、`.env`→含 `key=value` 且非 HTML、备份源码文件排除渲染后的 HTML 页面

结果进入「URL / 线索」表，来源标记为 `CTF-flag`、`CTF-提示注释`、`CTF-源码泄露` 等，并按证据强度分级，可用「最低证据强度」一键只看确凿线索。

---

## 界面

- **左侧参数区**：目标输入 → 收集模块（按「基础资产 / 探测与发现 / 内容分析」分组）→ 参数配置 → 开始 / 停止
- **右侧结果区**：顶部过滤栏 + 十一个选项卡——总览、画像、子域名、资产、CDN、端口、指纹、目录、线索、暴露面、日志（标签用短名以在一屏内排布，鼠标悬停显示全称与条数）
- **强度着色**：总览的危险级别、URL 的强度、接口的风险列按红 / 橙 / 蓝 / 灰着色，「高」加粗，一眼分辨可信度
- **状态栏**：实时阶段、目标、耗时与进度；运行日志采用深色面板，按 info / ok / warn / error 分级着色
- **空态引导**：无数据时表格中央给出该页用途与下一步操作，不会留一片空白
- **操作始终可见**：开始 / 停止固定在左下角，参数区独立滚动，不会把主按钮挤出可视区
- **深色 / 浅色主题**：菜单「视图」切换（`Ctrl+Shift+D` / `Ctrl+Shift+L`），选择会记住；等级与结论的语义色按明暗各配一套，深色下不会出现暗红压在深底上看不清

---

## 环境要求

- **Qt** 6.5 及以上（需 `Core` `Gui` `Widgets` `Network` `Concurrent` 模块）
- **CMake** 3.19 及以上
- **C++17** 编译器：MSVC 2019+ / MinGW 11+ / Clang

## 构建

### 命令行（Windows + MinGW 示例）

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_PREFIX_PATH="D:/Qt/6.10.2/mingw_64" `
  -DCMAKE_C_COMPILER="D:/Qt/Tools/mingw1310_64/bin/gcc.exe" `
  -DCMAKE_CXX_COMPILER="D:/Qt/Tools/mingw1310_64/bin/g++.exe" `
  -DCMAKE_MAKE_PROGRAM="D:/Qt/Tools/Ninja/ninja.exe"

cmake --build build --parallel
```

### Qt Creator

直接用 Qt Creator 打开根目录的 `CMakeLists.txt`，选择好 Kit 后构建即可。

### 可选构建选项

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `SRC_RECON_CONSOLE` | `OFF` | `ON` 时保留控制台窗口，便于调试 |

Windows 下构建完成后会自动调用 `windeployqt` 拷贝 Qt 运行库，产物可直接分发。

## 使用说明

1. 在「目标」输入框中填写域名、IP 或完整 URL（如 `example.com`、`1.2.3.4`、`https://x.com:8443`）。
2. 勾选需要执行的收集模块，按需调整并发线程、超时、字典等参数。
3. 点击「开始收集」；真实模式下会先弹出合法授权确认框。
4. 在右侧各分页查看结果，通过菜单「文件 → 导出为 CSV / JSON」保存。

### 参数说明

- **端口范围**：`common`（内置常见端口）、`1-1024`（区间）、`80,443,8000-8100`（混合列表）。
- **子域名 / 目录字典**：留空使用内置字典；也可选择外部 txt 文件，每行一个条目，`#` 开头为注释。
- **备案接口**：需包含 `{domain}` 占位符，例如 `https://api.vvhan.com/api/icp?url={domain}`。公共接口稳定性有限，正式使用建议替换为自有合规数据源。
- **智能降噪**：勾选后自动剔除第三方统计 / 公共 CDN 域名、占位示例、模板变量、静态资源与无意义占位值，避免误报。
- **最低证据强度**：`全部强度` 展示所有线索；`低及以上` 保留可疑线索；`中及以上` 只留 SourceMap、真实接口调用、内网信息等明确线索；`仅高强度` 只看 JWT / 云密钥 / 私钥 / 数据库连接串等确凿凭据。**这是贯穿全流程的全局阈值**：既在收集源头过滤低强度线索，也实时作用于结果表展示，并同步到 CSV / JSON 导出。
- **子域名接管检测**：默认开启，仅在目标存在 CNAME 时才发起页面抓取，规则见[子域名接管检测](#子域名接管检测)。
- **站点画像体检**：默认开启，对目标做配置面整体体检并给出评分，规则见[站点画像](#站点画像初步完整分析)。
- **CTF 初步侦查**：默认关闭的专用模块，能力与判定规则见[上方专项说明](#ctf-初步侦查)。
- **演示模式**：勾选后完全不发起任何网络请求，使用内置数据演示全部功能。

## 项目结构

```
src/
├── main.cpp                   程序入口、跨线程元类型注册
├── core/
│   ├── Types.h                全部结果数据结构
│   ├── EngineOptions.h        任务参数
│   ├── Wordlists.h            内置字典与端口表
│   ├── NetUtil.{h,cpp}        阻塞式 HTTP / DNS / Whois / TCP 工具集
│   ├── ReconState.h           跨模块共享资产状态（串联合并的基础设施）
│   ├── CdnDetect.{h,cpp}      CDN / WAF 签名库与判定核心（CNAME DoH、响应头）
│   ├── CdnIpRange.{h,cpp}     已知 CDN 网段表（用于置信度评估）
│   ├── JsExtract.{h,cpp}      JS / 页面中的 API 接口、敏感信息提取与证据强度分级
│   ├── NoiseFilter.{h,cpp}    噪声判定（第三方域名 / 占位 / 静态资源 / 无效值）
│   ├── DnsQuery.{h,cpp}       UDP/TCP DNS 查询（A/AAAA/CNAME/MX/NS/TXT）
│   ├── TlsProbe.{h,cpp}       TLS 握手与证书解析（协议 / 有效期 / SAN / 链校验）
│   ├── ExposureDetect.{h,cpp} Swagger/OpenAPI 解析、表单参数、.env 敏感项识别
│   ├── AssetRank.{h,cpp}      资产关联去重与优先级评分
│   ├── VulnDb.{h,cpp}         版本 → CVE 漏洞线索（启发式，仅供参考）
│   ├── ReconEngine.{h,cpp}    多线程调度引擎
│   ├── Settings.{h,cpp}       配置与界面主题持久化
│   └── DemoData.{h,cpp}       演示数据
├── modules/                   收集模块（统一实现 IReconModule 接口，含站点画像、接管检测、CDN、接口/暴露面、CTF 模块）
└── ui/
    ├── MainWindow.{h,cpp}     主窗口：参数面板、结果表、画像评分页、过滤与导出
    ├── Theme.h                深色 / 浅色两套样式表、调色板与语义色
    ├── resources.qrc          图标资源（复选框对勾、下拉箭头，深色版箭头）
    └── icons/                 自绘 SVG 图标
```

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
