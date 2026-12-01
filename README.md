# SRCRecon · SRC 信息收集工具

基于 **Qt6 + C++17** 的多线程资产信息收集客户端，面向 SRC / 众测 / 授权渗透测试场景。
提供图形界面，一次任务即可完成子域名、Whois/备案、端口、Web 指纹、目录与链接的批量收集，
结果可导出为 CSV / JSON。

> **免责声明**：本工具仅供**已获得合法授权**的安全测试与 SRC 众测使用。
> 请勿对未授权目标发起任何扫描或探测，使用者需自行承担因违规使用产生的一切后果。

---

## 功能特性

| 模块 | 说明 |
| --- | --- |
| **子域名枚举** | 证书透明日志（crt.sh） + 字典 DNS 爆破，自动检测 DNS 泛解析并过滤污染结果 |
| **基础资产信息** | Whois 注册信息解析、ICP 备案查询（可配置接口）、IP 归属地 / ASN |
| **CDN / WAF 识别** | CNAME 链（DoH 解析）与响应头 / Cookie 签名判定 Cloudflare、Akamai、阿里云、腾讯云、网宿等 CDN/WAF；结合**已知 CDN 网段**评估置信度，对非边缘 IP 做 Host 头直连探测**源站候选**，并按 IP 聚合虚拟主机与端口 |
| **端口与服务扫描** | 支持 `common` / `1-1024` / `80,443,8000-8100` 三种端口表达式，按 IP 去重并发 TCP 探测并抓取 Banner 识别服务，命中 CDN 边缘的 IP 自动跳过并标注 |
| **Web 指纹识别** | 提取标题、Server、X-Powered-By，识别 Nginx / Tomcat / Spring Boot / WordPress / ThinkPHP / Shiro 等中间件与 CMS，附 **WAF 标注**与**版本漏洞线索（仅供参考）** |
| **接口 / 暴露面分析** | 探测并解析 **Swagger / OpenAPI** JSON 文档、Actuator 端点、`.git/.env` 等敏感文件，提取真实接口 URL；从表单与 JS 中提取**可测试参数**，输出未授权/配置泄露等风险 |
| **目录/敏感路径探测** | 内置**约 360 条**字典并发探测，覆盖源码泄露、备份文件、Actuator / Swagger 全量端点、云元数据、配置凭据、中间件后台等敏感路径；含**软 404 / 通配响应内容指纹过滤**，显著降低误报 |
| **爬虫与链接收集** | 广度优先抓取，提取链接、JS、表单等资产，并从页面/JS 中提取 **API 接口路径**、**API Key / Token / 密钥**、**SourceMap** 与 **邮箱/手机号/内网 IP 等信息泄露线索**；每条结果附**证据强度与置信度** |
| **CTF 初步侦查** | 面向 Web CTF 的快速信息收集：提取页面 / JS **注释与提示**、**flag 特征**（flag{} / ctf{} / DASCTF{} 等，**含 base64 编码藏法**）、**隐藏字段**、**响应头**与页面标题；抓取页面引用的**同域 JS 文件**做二次分析；定向探测 **.git/.svn 版本控制泄露、www.zip / tar.gz 源码包、php.bak/~/.swp 备份、.env、WEB-INF、db.sql、hint、.DS_Store** 等 **70+ 条** CTF 常见敏感路径，并**自动解析 robots.txt / sitemap.xml 追加探测**；**403/401 标注「存在但受限」**；按**文件魔数 / 结构特征**校验（zip→PK、sqlite→SQLite format 3、.git/index→DIRC、.env→含 key=value），配合软 404 双层判定，结果按证据强度分级 |

其他特性：

- **智能降噪 + 证据强度分级**：自动剔除第三方统计/CDN 公共域名、占位示例、静态资源与无效值等噪声；对收集到的每条线索按可信度标注**强度（高/中/低/信息）与置信度（0-100）**——确凿凭据（JWT/AWS Key/私钥/数据库连接串）为高，SourceMap/接口调用/内网信息为中，邮箱/普通接口字面量为低。可通过「最低证据强度」调节收集严格度，从源头解决"收集结果水分大、误报多"的问题
- **全链路强度阈值**：「最低证据强度」是**全局开关**——收集时过滤低强度线索，结果表中实时隐藏低于阈值的行（总览/接口/目录/指纹/URL），CSV / JSON 导出同步应用同一阈值，展示与导出口径完全一致
- **结果过滤栏**：按关键字 / 来源 / 风险等级（含 URL 强度）实时过滤，导出 CSV / JSON 时同步应用过滤条件
- **优先级总览**：融合端口、Web 指纹、敏感路径、接口、CDN 源站等发现，按**危险级别与评分降序**排序，快速定位重点资产
- **跨模块智能串联**：子域名、端口、CDN 判定的发现通过共享状态传递给后续模块，Web 目标按存活服务自动扩展，避免每个模块只盯着根目标
- **多线程调度**：独立线程池 + 可配置并发数，UI 全程不卡顿
- **随时取消**：任务执行中可即时停止
- **演示模式**：一键切换为内置离线数据，无网络也能跑通完整流程
- **结果导出**：CSV（带 BOM，Excel 可直接打开）与 JSON，含优先级总览、CDN / 资产、接口 / 暴露面等分页
- **参数持久化**：字典路径、线程数等通过 `QSettings` 记忆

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
- **智能降噪过滤**：勾选后自动剔除第三方统计/公共 CDN、占位示例域名、静态资源、无意义占位值等噪声，避免误报。
- **最低证据强度**：`全部` 展示所有线索；`低及以上` 保留可疑线索；`中及以上` 只留 SourceMap、真实接口调用、内网信息等明确线索；`仅高强度` 只看 JWT / 云密钥 / 私钥 / 数据库连接串等确凿凭据。**这是贯穿全流程的全局阈值**：既在收集源头过滤低强度线索，也实时作用于结果表展示，并同步到 CSV / JSON 导出，三处口径一致。用于按需求控制收集严格度、减少误报。
- **CTF 初步侦查**：默认关闭的专用模块，面向 Web CTF 场景。勾选后对目标额外做一轮快速侦查——提取页面 / JS 注释中的提示、匹配 flag 特征串（含 base64 编码）、发现隐藏字段与响应头线索，抓取页面引用的同域 JS 做二次分析；并探测 **78 条** CTF 常见敏感路径（`.git/HEAD`、`.git/index`、`.svn/wc.db`、`www.zip`、`www.tar.gz`、`index.php.bak`、`.env`、`WEB-INF/web.xml`、`db.sql`、`hint`、`.DS_Store`、`phpinfo` 等），同时自动解析 `robots.txt` / `sitemap.xml` 把其中暴露的路径追加探测，403/401 会标注「存在但受限」（常见突破口）。所有命中都经过**软 404 双层判定 + 文件魔数/结构校验**，结果进入「URL / 链接」表，来源标记为 `CTF-*`，并按证据强度分级。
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
│   ├── ExposureDetect.{h,cpp} Swagger/OpenAPI 解析、表单参数、.env 敏感项识别
│   ├── AssetRank.{h,cpp}      资产关联去重与优先级评分
│   ├── VulnDb.{h,cpp}         版本 → CVE 漏洞线索（启发式，仅供参考）
│   ├── ReconEngine.{h,cpp}    多线程调度引擎
│   ├── Settings.{h,cpp}       配置持久化
│   └── DemoData.{h,cpp}       演示数据
├── modules/                   收集模块（统一实现 IReconModule 接口，含 CDN、接口/暴露面模块）
└── ui/                        Qt 界面
```

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
