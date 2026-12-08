# 任务日志

- 最后更新：2026-12-01 21:47
- 下次动作：任务完成；v1.4.1 已推送并同步工具箱，旧版备份在 .backup-20261201-214533

## 当前任务
- 目标：更新 https://github.com/wter-28/SRCRecon（本地 D:\MyDesktop\wter的项目\SRCRecon），修复信息收集误报风险问题，并补齐"收集强度/置信度"相关能力
- 阶段：已完成（第八轮：UI 与描述优化）
- 已完成：第八轮 新增 ui/Theme.h（全局 QSS + 强度语义色）；修复 main.cpp 硬编码版本 1.2.0（改为 CMake 注入 SRC_RECON_VERSION）；侧边栏模块按「基础资产 / 探测与发现 / 内容分析」分组并补全 tooltip；主次按钮配色；表格强度列红/橙/蓝/灰着色（高加粗）；日志面板改深色；状态栏增加目标/耗时/阶段；过滤栏文案与提示优化；README 重写功能描述、新增 CTF 专项与界面小节
- 未完成：暂无
- 阻塞：暂无

## 用户强调
- U1：用户原话："对其进行更新，我发现他在信息收集的时候会误报风险，收集没有强度"
- U2：用户指定使用 task-journal 与 GitHub 加速器 skill
- U3：用户澄清"收集没有强度"= "收集比较水"，指信息收集结果水分大、误报多、缺强度/置信度分级
- U4：用户已授权修改系统 hosts（2026-11-29 09:40 确认）

## 关键决策
- 2026-11-29 09:52：GitHub 直连被阻断，按授权写入 hosts（实测 IP，已备份），并配置 ghfast.top 镜像用于 git 中转。
- 2026-11-29 10:00：强度分级采用 4 档（高/中/低/信息），默认阈值 0（全部），避免一上来过滤掉用户期望看到的线索；置信度 90/65/35/15。
- 2026-11-29 10:03：原项目路径含中文导致 Qt moc 报 Invalid argument，改用英文临时目录复制源码编译验证，不改动原项目结构。

## 时间线
- 2026-11-29 09:33 任务开始：建立日志；发现工作区已有未提交改动（NoiseFilter 新增、JsExtract/Crawler/Exposure/MainWindow 修改），需在现有改动基础上继续。
- 2026-11-29 09:40 用户澄清"收集比较水"=结果水分大误报多、缺强度分级；授权修改 hosts。
- 2026-11-29 09:52 hosts 修复成功（STATUS=OK），github.com curl 200，git ls-remote 可达；发现远端多一个 fix 提交，stash + rebase + pop 成功合并。
- 2026-11-29 10:03 完成降噪与强度分级实现；英文临时目录编译成功（24/24，链接通过）。
- 2026-11-29 10:05 更新 README 与日志，准备提交推送。
- 2026-11-29 10:13 提交 9c60578（14 文件，1427 增 / 89 删）；镜像 push 因缺凭据卡住，移除全局镜像重定向改用直连。
- 2026-11-29 10:14 直连推送第三次成功（国内连接间歇抖动），远端 ls-remote 与本地 rev-parse 同为 9c60578，清理临时文件，任务完成。
- 2026-11-29 10:17 用户要求"不断加强"，启动第二轮加固。
- 2026-11-29 10:25 第二轮加固完成：NoiseFilter 增加国内统计域名（百度/友盟/CNZZ/51.la）、模板变量与环境变量引用识别、更多占位词；JsExtract 凭据扫描接入噪声值过滤 + 测试密钥（sk_test_等）降级；手机号过滤常见示例号、邮箱补充假域名；toAbsolute 过滤模板变量地址。
- 2026-11-29 10:27 英文临时目录编译通过（24/24），提交 54dd100，推送一次成功，远端 ls-remote 与本地 rev-parse 同为 54dd100。
- 2026-11-29 10:40 用户要求"对目录的加强（字典）"，启动第三轮。
- 2026-11-29 10:45 字典扩充至约 378 条（去重后 363），新增 Actuator 全量/Swagger 变体/云元数据/配置凭据/备份命名/中间件后台/上传调试接口；loadWordlist 与内置字典均去重；DirScanModule 增加内容指纹软 404/通配过滤。
- 2026-11-29 10:47 编译通过（24/24），提交 af86e9f，推送一次成功，远端一致；README 字典条数更新为约 360。
- 2026-11-29 11:00 用户要求「迭代」。发现「最低证据强度」开关仅作用于爬虫源头（CrawlerModule），UI 结果表与导出不受约束。第四轮改造：MainWindow 新增 severityLevelOf（高3/中2/低1/信息0），强度阈值判定收进 passResultFilter（UI 表格与 CSV/JSON 导出共用），connect 强度下拉实时刷新，severityMissing 纳入阈值判定，README 说明全局联动。
- 2026-11-29 11:05 英文临时目录编译通过（24/24），提交 e06ca58，推送一次成功，远端 ls-remote 与本地 rev-parse 同为 e06ca58。
- 2026-11-29 11:10 用户要求提交 github 并同步工具集。确认远端 42092ef 已最新；工具集 SRCRecon 是 dist 部署包副本且为旧版。启动第五轮：版本号 1.3.0、关于对话框、release-notes 更新。
- 2026-11-29 11:12 提交 ac782c6 并推送成功，远端与本地一致。
- 2026-11-29 11:15 重编译 v1.3 exe（1765624 字节），备份工具集旧文件后同步 exe/README/LICENSE；UTF-16 字符串校验确认新功能编入；dist 打包源同步，生成 SRCRecon-v1.3.0-win64.zip（15 MiB，平铺结构）。dist/ 被 .gitignore 忽略，打包产物不入 Git。
- 2026-12-01 09:55 用户要求"加入一种可以对网站进行初步侦查（CTF 方面），并加入一个复选框"。新增 CtfModule：注释/JS注释/flag/隐藏字段/响应头/目录列表/标题 + 32 条 CTF 敏感路径并发探测，软 404 与 .git/HEAD、.DS_Store 内容校验防误报，结果进 URL 表 source=CTF-*，按强度分级。UI 加「CTF 初步侦查」复选框（默认关闭）。编译 24/24 通过。
- 2026-12-01 10:02 提交 ca10f5f（10 文件 +461/-7），推送一次成功，远端 ls-remote 与本地 rev-parse 同为 ca10f5f。未 bump 版本（仍 1.3.0），未同步工具箱——留待用户确认是否发 1.4.0。
- 2026-12-01 10:25 用户要求"去加强"。第七轮深化 CTF 模块：路径 32→78 条（补 .git/index、.git/logs/HEAD、.svn/wc.db、.hg、WEB-INF/web.xml、tar.gz 源码包、db.sql、.env.bak、.bash_history、Dockerfile/composer.json、upload/tmp/include 等入口）；validateHit 覆盖全部类型（魔数/结构校验），软 404 改长度容差+前缀相似度；命中页面递归分析；robots/sitemap 解析追加探测；同域 JS 抓取分析；base64 flag 检测；403/401 标注存在但受限并对全站 403 站点关闭该判定。版本 1.3.0→1.4.0，关于对话框与 README 同步。英文临时目录编译 24/24 通过。
- 2026-12-01 10:03 提交 1889666（5 文件 +556/-113）并推送成功，远端与本地一致。工具箱同步：备份旧版到 .backup-20261201-100152，替换 exe(1897433 字节)/README/LICENSE（hash 校验一致），UTF-16 校验确认含 v1.4/CTF-robots/base64/存在但受限等新串；dist 打包源同步并生成 SRCRecon-v1.4.0-win64.zip（22 文件，平铺结构，15 MiB）。
- 2026-12-01 21:40 用户要求"优化一下 UI 和描述"。第八轮：发现 main.cpp 硬编码 applicationVersion="1.2.0"，与 CMake 1.4.0 不一致（窗口标题显示旧版本），改为 CMake target_compile_definitions 注入 SRC_RECON_VERSION。新增 src/ui/Theme.h：全局 QSS（浅色专业风、GroupBox 圆角、主/次按钮、选项卡下划线、表格表头、深色日志面板）+ severityColor/logColor。UI 改动：模块按三组分类并补全 9 个 tooltip；字典按钮 "..."→"浏览"；筛选栏文案与提示；强度列着色（高红/中橙/低蓝/信息灰，高加粗）；状态栏加目标与耗时；选项卡标题无数据时不显示 (0)。README 重写开头与功能表，新增 CTF 专项说明与界面小节，ui 结构补 Theme.h。
- 2026-12-01 21:46 提交 84970b1 并推送成功（远端一致）。因修复了版本号显示缺陷，版本 1.4.0→1.4.1 作为发行标识，重新编译（1931349 字节），工具箱同步（备份 .backup-20261201-214533，hash 一致），dist 生成 SRCRecon-v1.4.1-win64.zip（22 文件 / 15 MiB）；UTF-16 校验 exe 含 1.4.1 与新界面文案。
- 2026-12-08 09:40 用户要求"修复 UI 上的 bug，并加强对所给网站的初步完整分析能力"。第九轮：
  1) UI 修复（截图复现后逐项处理）：滚动区视口未铺底色导致分组标题落在深色块；主按钮随参数区滚走 → 改固定底栏，开始/停止常驻；复选框无对勾、下拉框无箭头 → 新增 resources.qrc + 自绘 SVG（check / chevron）；数字框滚轮误改 → eventFilter 未聚焦时把滚轮让给滚动区；状态栏文字裁切、过滤栏"显示 x / y 行"溢出 → 缩短文案并留右内边距；侧栏控件按文字算出的最小宽度使面板超出视口、右侧被裁切 → findChildren 统一 setMinimumWidth(1)；空表格加居中空态引导。
  2) 新增站点画像模块：core/DnsQuery（UDP/TCP DNS：A/AAAA/CNAME/MX/NS/TXT）、core/TlsProbe（握手协议、证书签发者/有效期/域名匹配/链校验/SAN）、modules/SiteProfileModule（连通性与重定向、12 项安全响应头逐项评估、版本泄露头、Cookie 属性审计、CORS、SPF/DMARC、robots/sitemap/security.txt、页面画像），输出 0-100 评分与 A-E 等级，结论按严重度降序并附修复建议；结果汇入总览（来源"站点画像"）。
  3) 界面：新增「画像」选项卡（评分徽标 + 检测项表），11 个选项卡改短名避免标签栏出现滚动箭头（全称与条数进 tooltip），总览表列宽显式分配修复「发现」被压成省略号，观测值列宽 300 修复响应头/证书链被截断。
  4) 修复缺陷：DemoData 用 QString::fromLatin1 解析 UTF-8 中文字面量，导致演示模式目录备注乱码 → 改 fromUtf8（CdnIpRange 同改）。版本 1.4.1 → 1.5.0。
  5) 验证：中文路径下 moc 仍报错，改在 C:/tmp/srcrecon_build 英文目录编译，31 个目标全部通过；用 `--shot / --demoshot` 临时钩子（仅在临时目录副本中，不进仓库）自截图核对：侧栏不再裁切、按钮常驻、标签栏 11 项一屏可见、画像评分与检测项渲染正常、演示数据中文正常。
- 2026-12-08 10:03 站点画像真机自检（通过临时 CLI 入口直跑模块，入口不进仓库），对 https://example.com 输出 34 项检测：发现并修正 4 处输出缺陷——TLS 套件位数取 encryptionMethod() 得到「AES 位」（改用 usedBits() → 256 位）、响应体积 <1KB 被四舍五入成 0 KB（改按字节显示）、健康证书也挂「临近到期」建议（改为仅 ≤30 天或过期时提示）、Null MX 显示成孤立「0」（改为「未启用邮件」）。提交 aea3597 推送成功；工具箱与 dist 重打包为 SRCRecon-v1.5.0-win64.zip（15.2 MiB，22 文件平铺）。

- 2026-12-08 10:20 用户要求"深色主题 + 加强自己的侦察"。第十轮：
  1) 深色主题：Theme.h 重写为 Dark/Light 双样式表 + `theme::palette()` 调色板，`severityColor`/`verdictColor`/`scoreText`/`mutedText` 全部按明暗自适应（深色下用 #ff6b6b / #f5a524 / #5aa9ff，避免暗红压在深底上看不清）；新增深色下拉/数字框箭头图标（chevron-*-light.svg）并登记 qrc；菜单「视图 → 深色/浅色主题」（Ctrl+Shift+D/L），选择持久化到 `ui/theme`；`applyTheme()` 同时设样式表与调色板（只换样式表会让 QMessageBox/QFileDialog 白底白字），切换后 `recolorResults()` 按新配色重刷等级列与画像结论色；侧栏滚动视口底色随之刷新。
  2) 新增子域名接管检测模块：core 侧给 ReconState 加 `addFinding/findings`（模块可直接产出总览级条目），AssetRank 增加「接管风险」类别加权 +20 并并入排序；TakeoverModule 取 CNAME 链（复用 CDN 结果或单独查询）→ 链末端匹配 50 余个易接管厂商 → 抓页面用未认领文案确认，高/中/低三档；无固定文案的厂商仅在页面不可用时报低，正常接入不产生噪声。
  3) 目录扫描二次探测：通配/软 404 基准改为并发前逐目标预探测（原实现多线程读写同一 QHash 不安全）；命中后推导 `.bak/~/.swp/.zip/.old/.save` 备份副本，并对已命中目录再探一层（Wordlists 新增 `subDirectories()` 28 条 + `backupVariants()`），单次上限 480 个候选，备份副本只认非 HTML 响应。
  4) 暴露面 Git 深挖：命中 `.git/HEAD` 后解析 `.git/index`（DIRC 格式，8 字节对齐）还原源码文件清单、`.git/config` 提取 remote 地址，分别按高/中危入库。
  5) 顺带修缺陷：`applyOptions` 漏回填 `m_cbExposure`，导致「接口/暴露面分析」勾选状态与设置不一致（默认开启却显示未勾选）。
  6) 验证：C:/tmp/srcrecon_build 全量重建通过；用临时钩子（不进仓库）截图核对深色/浅色两套界面、主题切换后等级色刷新；对 www.microsoft.com 验证 CNAME 解析与厂商匹配链路（edgekey.net 正确不命中）；本地起 http.server 造测试站点验证衍生探测——目录递归命中 /admin/tmp/、备份副本命中 phpinfo.php.bak。版本 1.5.0 → 1.6.0。
