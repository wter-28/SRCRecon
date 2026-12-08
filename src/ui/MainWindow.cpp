#include "ui/MainWindow.h"

#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QBrush>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFont>
#include <QFormLayout>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenuBar>
#include <QMessageBox>
#include <QPalette>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStatusBar>
#include <QStringConverter>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextStream>
#include <QTime>
#include <QVBoxLayout>

#include "core/ReconEngine.h"
#include "core/Settings.h"
#include "ui/Theme.h"

namespace src {

namespace {

constexpr int kMaxTableRows = 20000;

/// 选项卡固定顺序：新增选项卡时必须同步这里的枚举
enum TabIndex {
    TabSummary = 0,
    TabProfile,
    TabSub,
    TabAsset,
    TabCdn,
    TabPort,
    TabFinger,
    TabDir,
    TabUrl,
    TabEndpoint,
    TabLog,
};

/// 结果表在选项卡中的位置与「来源」列索引（-1 表示该表没有来源列）
struct TabColumn {
    int source;
    int severity;
};

TabColumn columnsOf(int tabIndex)
{
    static const TabColumn table[] = {
        {3, 4},    // TabSummary：来源 / 危险级别
        {-1, 4},   // TabProfile：结论列着色，风险列固定第 4 列
        {2, -1},   // TabSub
        {-1, -1},  // TabAsset
        {-1, -1},  // TabCdn
        {-1, -1},  // TabPort
        {-1, -1},  // TabFinger
        {-1, -1},  // TabDir
        {6, -1},   // TabUrl
        {2, 5},    // TabEndpoint
    };
    const int count = int(sizeof(table) / sizeof(table[0]));
    if (tabIndex < 0 || tabIndex >= count)
        return TabColumn{-1, -1};
    return table[tabIndex];
}

/// 将强度/风险等级文本统一映射为等级：高=3 中=2 低=1 信息/空=0。
/// 用于「最低证据强度」阈值判定，口径与 jsx::strengthLevel 一致。
int severityLevelOf(const QString &text)
{
    if (text == QStringLiteral("高"))   return 3;
    if (text == QStringLiteral("中"))   return 2;
    if (text == QStringLiteral("低"))   return 1;
    return 0;  // 信息 / 未知 / 空
}

QTableWidget *makeTable(QWidget *parent, const QStringList &headers)
{
    auto *t = new QTableWidget(parent);
    t->setColumnCount(headers.size());
    t->setHorizontalHeaderLabels(headers);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setSelectionMode(QAbstractItemView::ExtendedSelection);
    t->setAlternatingRowColors(true);
    t->setSortingEnabled(false);
    t->verticalHeader()->setVisible(false);
    t->verticalHeader()->setDefaultSectionSize(24);
    t->horizontalHeader()->setStretchLastSection(true);
    t->horizontalHeader()->setMinimumSectionSize(70);
    t->horizontalHeader()->setHighlightSections(false);
    return t;
}

void addRow(QTableWidget *t, const QStringList &cols)
{
    if (t->rowCount() >= kMaxTableRows)
        return;

    const int r = t->rowCount();
    t->insertRow(r);
    for (int c = 0; c < cols.size() && c < t->columnCount(); ++c) {
        auto *item = new QTableWidgetItem(cols.at(c));
        item->setToolTip(cols.at(c));
        t->setItem(r, c, item);
    }
}

QString csvEscape(const QString &s)
{
    QString v = s;
    v.replace(QLatin1Char('"'), QStringLiteral("\"\""));
    if (v.contains(QLatin1Char(',')) || v.contains(QLatin1Char('"'))
        || v.contains(QLatin1Char('\n')))
        return QLatin1Char('"') + v + QLatin1Char('"');
    return v;
}

QString fmtSize(qint64 n)
{
    return n > 0 ? QString::number(n) : QStringLiteral("-");
}

/// 耗时的人类可读格式
QString fmtDuration(qint64 ms)
{
    if (ms < 1000)
        return QStringLiteral("%1 ms").arg(qMax<qint64>(0, ms));
    const qint64 s = ms / 1000;
    if (s < 60)
        return QStringLiteral("%1 秒").arg(s);
    const qint64 m = s / 60;
    if (m < 60)
        return QStringLiteral("%1 分 %2 秒").arg(m).arg(s % 60);
    return QStringLiteral("%1 时 %2 分").arg(m / 60).arg(m % 60);
}

/// 各结果表「来源」列索引（-1 表示该表没有来源列），与选项卡 0..8 顺序一致
int sourceColumnOf(int tabIndex)
{
    return columnsOf(tabIndex).source;
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), m_engine(new ReconEngine(this))
{
    // 标题随应用版本动态生成，避免与 applicationVersion 不一致
    setWindowTitle(QStringLiteral("SRCRecon · SRC 信息收集工具 v%1")
                       .arg(QApplication::applicationVersion()));
    resize(1400, 860);

    buildMenu();
    buildUi();
    applyTheme();  // 样式表 + 调色板 + 等级配色一次性应用，切换主题时复用

    connect(m_engine, &ReconEngine::started, this, &MainWindow::onEngineStarted);
    connect(m_engine, &ReconEngine::logMessage, this, &MainWindow::onLog);
    connect(m_engine, &ReconEngine::stageChanged, this, &MainWindow::onStage);
    connect(m_engine, &ReconEngine::progressChanged, this, &MainWindow::onProgress);
    connect(m_engine, &ReconEngine::subdomainsFound, this, &MainWindow::onSubdomains);
    connect(m_engine, &ReconEngine::whoisFound, this, &MainWindow::onWhois);
    connect(m_engine, &ReconEngine::icpFound, this, &MainWindow::onIcp);
    connect(m_engine, &ReconEngine::ipLocationFound, this, &MainWindow::onIpLocation);
    connect(m_engine, &ReconEngine::portsFound, this, &MainWindow::onPorts);
    connect(m_engine, &ReconEngine::fingerprintsFound, this, &MainWindow::onFingerprints);
    connect(m_engine, &ReconEngine::dirsFound, this, &MainWindow::onDirs);
    connect(m_engine, &ReconEngine::urlsFound, this, &MainWindow::onUrls);
    connect(m_engine, &ReconEngine::cdnFound, this, &MainWindow::onCdn);
    connect(m_engine, &ReconEngine::endpointsFound, this, &MainWindow::onEndpoints);
    connect(m_engine, &ReconEngine::summaryFound, this, &MainWindow::onSummary);
    connect(m_engine, &ReconEngine::profileFound, this, &MainWindow::onProfile);
    connect(m_engine, &ReconEngine::finished, this, &MainWindow::onEngineFinished);

    connect(m_startBtn, &QPushButton::clicked, this, &MainWindow::onStart);
    connect(m_stopBtn, &QPushButton::clicked, this, &MainWindow::onStop);
    connect(m_targetEdit, &QLineEdit::returnPressed, this, &MainWindow::onStart);

    EngineOptions opt;
    settings::load(opt);
    applyOptions(opt);

    setBusy(false);
    updateTabTitles();
    refreshSourceOptions();
    applyResultFilter();

    appendLog(QStringLiteral("info"),
              QStringLiteral("请仅对已获得合法授权的目标进行信息收集。"));
}

MainWindow::~MainWindow()
{
    if (m_engine)
        m_engine->stop();
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (m_engine && m_engine->isRunning()) {
        const auto ret = QMessageBox::question(this, QStringLiteral("确认退出"),
                                              QStringLiteral("任务仍在执行，确定要退出吗？"));
        if (ret != QMessageBox::Yes) {
            event->ignore();
            return;
        }
        m_engine->stop();
    }
    event->accept();
}

void MainWindow::buildMenu()
{
    QMenu *fileMenu = menuBar()->addMenu(QStringLiteral("文件(&F)"));
    fileMenu->addAction(QStringLiteral("导出为 CSV..."), this, &MainWindow::onExportCsv);
    fileMenu->addAction(QStringLiteral("导出为 JSON..."), this, &MainWindow::onExportJson);
    fileMenu->addSeparator();
    fileMenu->addAction(QStringLiteral("退出"), this, &QWidget::close);

    QMenu *viewMenu = menuBar()->addMenu(QStringLiteral("视图(&V)"));
    auto *themeGroup = new QActionGroup(this);
    themeGroup->setExclusive(true);
    m_actDark  = viewMenu->addAction(QStringLiteral("深色主题"));
    m_actLight = viewMenu->addAction(QStringLiteral("浅色主题"));
    for (QAction *a : {m_actDark, m_actLight}) {
        a->setCheckable(true);
        themeGroup->addAction(a);
    }
    m_actDark->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+D")));
    m_actLight->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+L")));
    connect(m_actDark, &QAction::triggered, this, [this]() { onSwitchTheme(true); });
    connect(m_actLight, &QAction::triggered, this, [this]() { onSwitchTheme(false); });

    QMenu *helpMenu = menuBar()->addMenu(QStringLiteral("帮助(&H)"));
    helpMenu->addAction(QStringLiteral("关于"), this, &MainWindow::onAbout);
}

void MainWindow::buildUi()
{
    auto *splitter = new QSplitter(Qt::Horizontal, this);
    splitter->addWidget(buildSidePanel());
    splitter->addWidget(buildResultTabs());
    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({380, 1020});
    splitter->setChildrenCollapsible(false);
    setCentralWidget(splitter);

    m_stageLabel = new QLabel(QStringLiteral("就绪，等待开始"));
    m_stageLabel->setObjectName(QStringLiteral("statusHint"));
    m_stageLabel->setAlignment(Qt::AlignVCenter | Qt::AlignLeft);

    m_targetLabel = new QLabel(QStringLiteral("目标：—"));
    m_targetLabel->setObjectName(QStringLiteral("statusHint"));
    m_targetLabel->setMaximumWidth(320);
    m_targetLabel->setAlignment(Qt::AlignVCenter | Qt::AlignRight);

    m_elapsedLabel = new QLabel(QStringLiteral("耗时：—"));
    m_elapsedLabel->setObjectName(QStringLiteral("statusHint"));
    m_elapsedLabel->setAlignment(Qt::AlignVCenter | Qt::AlignRight);

    m_progress = new QProgressBar;
    m_progress->setFixedWidth(200);
    m_progress->setFixedHeight(16);
    m_progress->setRange(0, 100);
    m_progress->setValue(0);
    m_progress->setTextVisible(true);

    // 状态栏高度固定：否则在 150% 缩放下文字会被窗口边缘裁掉
    statusBar()->setSizeGripEnabled(false);
    statusBar()->setFixedHeight(30);
    statusBar()->addWidget(m_stageLabel, 1);
    statusBar()->addPermanentWidget(m_targetLabel);
    statusBar()->addPermanentWidget(new QLabel(QStringLiteral("  ")));
    statusBar()->addPermanentWidget(m_elapsedLabel);
    statusBar()->addPermanentWidget(new QLabel(QStringLiteral("  ")));
    statusBar()->addPermanentWidget(m_progress);
}

QWidget *MainWindow::buildSidePanel()
{
    auto *container = new QWidget;
    auto *outer = new QVBoxLayout(container);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);

    auto *panel = new QWidget;
    panel->setObjectName(QStringLiteral("sidePanel"));
    auto *v = new QVBoxLayout(panel);
    v->setContentsMargins(12, 10, 12, 12);
    v->setSpacing(10);

    // ---- 目标 ----
    auto *targetBox = new QGroupBox(QStringLiteral("目标"));
    auto *tv = new QVBoxLayout(targetBox);
    m_targetEdit = new QLineEdit;
    m_targetEdit->setPlaceholderText(QStringLiteral("example.com / 1.2.3.4 / https://x.com:8443"));
    m_targetEdit->setClearButtonEnabled(true);
    tv->addWidget(m_targetEdit);
    auto *tip = new QLabel(QStringLiteral("支持域名、IP 或完整 URL，回车即开始"));
    tip->setObjectName(QStringLiteral("hintLabel"));
    tv->addWidget(tip);
    v->addWidget(targetBox);

    // ---- 模块 ----
    auto *modBox = new QGroupBox(QStringLiteral("收集模块"));
    auto *mv = new QVBoxLayout(modBox);
    mv->setSpacing(2);

    auto addSection = [&](const QString &title) {
        auto *lbl = new QLabel(title);
        lbl->setObjectName(QStringLiteral("sectionTitle"));
        mv->addWidget(lbl);
    };

    m_cbProfile = new QCheckBox(QStringLiteral("站点画像体检（HTTP · TLS · DNS · 安全头）"));
    m_cbProfile->setToolTip(QStringLiteral(
        "拿到目标后先做整体检查：连通性与重定向、TLS 与证书、安全响应头逐项评估、"
        "Cookie 属性、DNS 记录（含 SPF/DMARC/泛解析）、OPTIONS/CORS、robots 与页面画像，"
        "并给出 0-100 安全配置评分"));

    m_cbSub = new QCheckBox(QStringLiteral("子域名枚举（证书日志 + 字典）"));
    m_cbSub->setToolTip(QStringLiteral("通过 crt.sh 证书透明日志与字典 DNS 爆破发现子域名，含泛解析检测"));
    m_cbTakeover = new QCheckBox(QStringLiteral("子域名接管检测（CNAME · 云服务）"));
    m_cbTakeover->setToolTip(QStringLiteral(
        "把每个子域名的 CNAME 链与 50 余个易接管云服务（GitHub Pages、S3、Azure、Heroku、"
        "Netlify 等）比对，并抓取页面确认资源是否尚未被认领；命中说明他人可抢注并完全控制该域名"));
    m_cbCdn = new QCheckBox(QStringLiteral("CDN / WAF 识别与资产聚合"));
    m_cbCdn->setToolTip(QStringLiteral("依据 CNAME 链与响应头签名判定厂商，识别源站候选并聚合资产"));
    m_cbAsset = new QCheckBox(QStringLiteral("基础资产信息（Whois · 备案 · IP 归属）"));
    m_cbAsset->setToolTip(QStringLiteral("查询域名 Whois、ICP 备案与 IP 归属地等注册信息"));

    m_cbPort = new QCheckBox(QStringLiteral("端口与服务扫描（按 IP 聚合）"));
    m_cbPort->setToolTip(QStringLiteral("按 IP 聚合去重后扫描常见端口或自定义范围，含 Banner 指纹识别"));
    m_cbFinger = new QCheckBox(QStringLiteral("Web 指纹识别（WAF · CVE 线索）"));
    m_cbFinger->setToolTip(QStringLiteral("识别标题、Server、中间件、CMS、框架与 WAF，并附版本漏洞线索（仅供参考）"));
    m_cbDir = new QCheckBox(QStringLiteral("目录 / 敏感路径探测（约 360 条字典）"));
    m_cbDir->setToolTip(QStringLiteral("内置字典并发探测源码泄露、备份文件、Actuator、Swagger 等，含软 404 过滤"));

    m_cbCrawl = new QCheckBox(QStringLiteral("爬虫 / JS 扫描（接口 · 密钥 · 信息泄露）"));
    m_cbCrawl->setToolTip(QStringLiteral("广度优先抓取页面与 JS，提取接口路径、参数名、硬编码凭据、SourceMap 与信息泄露线索"));
    m_cbExposure = new QCheckBox(QStringLiteral("接口 / 暴露面分析（Swagger · Actuator）"));
    m_cbExposure->setToolTip(QStringLiteral("解析 Swagger / OpenAPI 文档，探测 Actuator、.git/.env 等敏感面与表单参数"));
    m_cbCtf = new QCheckBox(QStringLiteral("CTF 初步侦查（flag · 注释 · 源码泄露）"));
    m_cbCtf->setToolTip(QStringLiteral(
        "面向 Web CTF：提取页面/JS 注释与提示、flag 特征（含 base64）、隐藏字段、响应头，"
        "探测 78 条 CTF 常见敏感路径，并解析 robots.txt / sitemap.xml 追加探测"));

    addSection(QStringLiteral("站点体检"));
    mv->addWidget(m_cbProfile);

    addSection(QStringLiteral("基础资产"));
    for (QCheckBox *cb : {m_cbSub, m_cbTakeover, m_cbCdn, m_cbAsset})
        mv->addWidget(cb);

    addSection(QStringLiteral("探测与发现"));
    for (QCheckBox *cb : {m_cbPort, m_cbFinger, m_cbDir})
        mv->addWidget(cb);

    addSection(QStringLiteral("内容分析"));
    for (QCheckBox *cb : {m_cbCrawl, m_cbExposure, m_cbCtf})
        mv->addWidget(cb);

    v->addWidget(modBox);

    // ---- 参数 ----
    auto *paramBox = new QGroupBox(QStringLiteral("参数配置"));
    auto *form = new QFormLayout(paramBox);
    form->setLabelAlignment(Qt::AlignRight);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    form->setHorizontalSpacing(10);
    form->setVerticalSpacing(8);

    m_threadsSpin = new QSpinBox;
    m_threadsSpin->setRange(1, 256);
    form->addRow(QStringLiteral("并发线程"), m_threadsSpin);

    m_timeoutSpin = new QSpinBox;
    m_timeoutSpin->setRange(500, 60000);
    m_timeoutSpin->setSingleStep(500);
    m_timeoutSpin->setSuffix(QStringLiteral(" ms"));
    form->addRow(QStringLiteral("请求超时"), m_timeoutSpin);

    m_portSpecEdit = new QLineEdit;
    m_portSpecEdit->setPlaceholderText(QStringLiteral("common / 1-1024 / 80,443,8000-8100"));
    form->addRow(QStringLiteral("端口范围"), m_portSpecEdit);

    auto *subRow = new QWidget;
    auto *subLay = new QHBoxLayout(subRow);
    subLay->setContentsMargins(0, 0, 0, 0);
    subLay->setSpacing(6);
    m_subDictEdit = new QLineEdit;
    m_subDictEdit->setPlaceholderText(QStringLiteral("留空使用内置字典"));
    auto *subBtn = new QPushButton(QStringLiteral("浏览"));
    subBtn->setFixedWidth(52);
    subLay->addWidget(m_subDictEdit);
    subLay->addWidget(subBtn);
    form->addRow(QStringLiteral("子域名字典"), subRow);
    connect(subBtn, &QPushButton::clicked, this, &MainWindow::onBrowseSubdomainDict);

    auto *dirRow = new QWidget;
    auto *dirLay = new QHBoxLayout(dirRow);
    dirLay->setContentsMargins(0, 0, 0, 0);
    dirLay->setSpacing(6);
    m_dirDictEdit = new QLineEdit;
    m_dirDictEdit->setPlaceholderText(QStringLiteral("留空使用内置字典"));
    auto *dirBtn = new QPushButton(QStringLiteral("浏览"));
    dirBtn->setFixedWidth(52);
    dirLay->addWidget(m_dirDictEdit);
    dirLay->addWidget(dirBtn);
    form->addRow(QStringLiteral("目录字典"), dirRow);
    connect(dirBtn, &QPushButton::clicked, this, &MainWindow::onBrowseDirDict);

    m_crawlPagesSpin = new QSpinBox;
    m_crawlPagesSpin->setRange(1, 2000);
    form->addRow(QStringLiteral("爬虫页数上限"), m_crawlPagesSpin);

    m_crawlDepthSpin = new QSpinBox;
    m_crawlDepthSpin->setRange(0, 6);
    form->addRow(QStringLiteral("爬虫深度"), m_crawlDepthSpin);

    m_crawlExternalCheck = new QCheckBox(QStringLiteral("跟随站外链接"));
    m_crawlExternalCheck->setToolTip(QStringLiteral("默认只抓取同域链接，开启后会跟随其他域名的链接（范围会明显扩大）"));
    form->addRow(QString(), m_crawlExternalCheck);

    m_noiseCheck = new QCheckBox(QStringLiteral("智能降噪（第三方 · 占位值）"));
    m_noiseCheck->setToolTip(QStringLiteral(
        "自动剔除第三方统计/CDN 公共域名、占位示例值（如 your_api_key、${TOKEN}）、"
        "静态资源与无意义重复值，减少无价值结果"));
    form->addRow(QString(), m_noiseCheck);

    m_minStrengthCombo = new QComboBox;
    m_minStrengthCombo->addItem(QStringLiteral("全部强度"), 0);
    m_minStrengthCombo->addItem(QStringLiteral("低及以上"), 1);
    m_minStrengthCombo->addItem(QStringLiteral("中及以上"), 2);
    m_minStrengthCombo->addItem(QStringLiteral("仅高强度"), 3);
    m_minStrengthCombo->setToolTip(
        QStringLiteral("全局筛选阈值：收集时过滤低强度线索，并同步作用于结果展示与 CSV/JSON 导出"));
    form->addRow(QStringLiteral("最低证据强度"), m_minStrengthCombo);

    m_icpApiEdit = new QLineEdit;
    m_icpApiEdit->setPlaceholderText(QStringLiteral("含 {domain} 的接口地址"));
    form->addRow(QStringLiteral("备案接口"), m_icpApiEdit);

    v->addWidget(paramBox);

    m_demoCheck = new QCheckBox(QStringLiteral("演示模式（不发起真实请求）"));
    m_demoCheck->setToolTip(QStringLiteral("勾选后完全不联网，使用内置数据演示各模块效果，适合首次体验"));
    v->addWidget(m_demoCheck);

    v->addStretch();

    // 侧栏在窄窗口下必须能压缩：复选框 / 输入框按文字计算出的最小宽度会让
    // 面板整体超出滚动区视口，导致右侧被裁切（边框、按钮、输入框右半边丢失）。
    // 显式给出 1px 最小宽度即可覆盖 QLayout 对 minimumSizeHint 的取大逻辑。
    for (QWidget *w : panel->findChildren<QWidget *>()) {
        if (qobject_cast<QCheckBox *>(w) || qobject_cast<QLineEdit *>(w)
            || qobject_cast<QComboBox *>(w) || qobject_cast<QSpinBox *>(w)
            || qobject_cast<QGroupBox *>(w))
            w->setMinimumWidth(1);
    }

    // ---- 滚动区（参数较多，滚动查看） ----
    m_sideScroll = new QScrollArea;
    m_sideScroll->setWidgetResizable(true);
    m_sideScroll->setWidget(panel);
    m_sideScroll->setMinimumWidth(320);
    m_sideScroll->setFrameShape(QFrame::NoFrame);
    m_sideScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    // 视口显式铺底色，避免露出系统窗口底色；具体色值随主题在 applyTheme 里刷新
    m_sideScroll->viewport()->setAutoFillBackground(true);
    outer->addWidget(m_sideScroll, 1);

    // ---- 固定底栏：主操作始终可见，不随滚动区滚走 ----
    auto *footer = new QWidget;
    footer->setObjectName(QStringLiteral("footerBar"));
    auto *fl = new QVBoxLayout(footer);
    fl->setContentsMargins(12, 8, 12, 10);
    fl->setSpacing(6);

    m_moduleCountLabel = new QLabel;
    m_moduleCountLabel->setObjectName(QStringLiteral("footerHint"));
    fl->addWidget(m_moduleCountLabel);

    auto *btnRow = new QHBoxLayout;
    btnRow->setSpacing(8);
    m_startBtn = new QPushButton(QStringLiteral("开始收集"));
    m_startBtn->setObjectName(QStringLiteral("primaryBtn"));
    m_startBtn->setMinimumHeight(36);
    m_startBtn->setCursor(Qt::PointingHandCursor);
    m_stopBtn = new QPushButton(QStringLiteral("停止"));
    m_stopBtn->setObjectName(QStringLiteral("dangerBtn"));
    m_stopBtn->setMinimumHeight(36);
    m_stopBtn->setCursor(Qt::PointingHandCursor);
    btnRow->addWidget(m_startBtn, 2);
    btnRow->addWidget(m_stopBtn, 1);
    fl->addLayout(btnRow);

    outer->addWidget(footer);

    // 滚轮误触保护：未获得焦点的数字框 / 下拉框不响应滚轮，改为滚动侧栏
    for (QWidget *w : panel->findChildren<QWidget *>()) {
        if (qobject_cast<QSpinBox *>(w) || qobject_cast<QComboBox *>(w))
            w->installEventFilter(this);
    }
    for (QWidget *w : footer->findChildren<QWidget *>()) {
        if (qobject_cast<QSpinBox *>(w) || qobject_cast<QComboBox *>(w))
            w->installEventFilter(this);
    }

    for (QCheckBox *cb : {m_cbProfile, m_cbSub, m_cbTakeover, m_cbCdn, m_cbAsset, m_cbPort,
                          m_cbFinger, m_cbDir, m_cbCrawl, m_cbExposure, m_cbCtf})
        connect(cb, &QCheckBox::toggled, this, &MainWindow::updateModuleCount);

    updateModuleCount();
    return container;
}

bool MainWindow::eventFilter(QObject *obj, QEvent *event)
{
    // 空态提示跟随表格视口尺寸变化
    if (m_emptyHint && event->type() == QEvent::Resize && obj == m_emptyHint->parentWidget()) {
        if (auto *vp = qobject_cast<QWidget *>(obj))
            m_emptyHint->setGeometry(vp->rect());
    }

    // 侧栏滚轮：未聚焦的输入控件把滚轮事件让给滚动区
    if (event->type() == QEvent::Wheel) {
        auto *w = qobject_cast<QWidget *>(obj);
        if (w && !w->hasFocus() && w->isEnabled()) {
            if (m_sideScroll && m_sideScroll->viewport()
                && m_sideScroll->isAncestorOf(w)) {
                QCoreApplication::sendEvent(m_sideScroll->viewport(), event);
                return true;
            }
        }
    }

    return QMainWindow::eventFilter(obj, event);
}

QWidget *MainWindow::buildResultTabs()
{
    auto *container = new QWidget(this);
    auto *v = new QVBoxLayout(container);
    v->setContentsMargins(0, 4, 0, 0);
    v->setSpacing(6);

    // ---- 结果过滤栏（位于选项卡上方）----
    auto *filterRow = new QHBoxLayout;
    filterRow->setSpacing(8);
    m_filterEdit = new QLineEdit;
    m_filterEdit->setPlaceholderText(QStringLiteral("关键字过滤：URL / 主机 / 备注 / Banner"));
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setMinimumWidth(180);
    m_filterEdit->setFixedHeight(30);
    m_filterEdit->setToolTip(QStringLiteral("对当前选项卡内所有列做包含匹配，仅影响展示与导出"));
    filterRow->addWidget(m_filterEdit, 1);

    m_sourceCombo = new QComboBox;
    m_sourceCombo->addItem(QStringLiteral("全部来源"));
    m_sourceCombo->setFixedWidth(150);
    m_sourceCombo->setFixedHeight(30);
    m_sourceCombo->setToolTip(QStringLiteral("按来源筛选，例如爬虫页面 / JS接口 / 敏感信息 / CTF-flag"));
    filterRow->addWidget(m_sourceCombo);

    m_severityCombo = new QComboBox;
    m_severityCombo->addItem(QStringLiteral("全部风险"));
    m_severityCombo->addItem(QStringLiteral("高"));
    m_severityCombo->addItem(QStringLiteral("中"));
    m_severityCombo->addItem(QStringLiteral("低"));
    m_severityCombo->addItem(QStringLiteral("信息"));
    m_severityCombo->setFixedWidth(110);
    m_severityCombo->setFixedHeight(30);
    m_severityCombo->setToolTip(QStringLiteral("按风险 / 证据强度等级精确筛选"));
    filterRow->addWidget(m_severityCombo);

    m_filterResetBtn = new QPushButton(QStringLiteral("重置筛选"));
    m_filterResetBtn->setObjectName(QStringLiteral("ghostBtn"));
    m_filterResetBtn->setFixedSize(88, 30);
    m_filterResetBtn->setToolTip(QStringLiteral("清空关键字、来源与风险条件"));
    filterRow->addWidget(m_filterResetBtn);

    m_filterInfoLabel = new QLabel(QStringLiteral("0 / 0 行"));
    m_filterInfoLabel->setObjectName(QStringLiteral("hintLabel"));
    m_filterInfoLabel->setFixedWidth(84);
    m_filterInfoLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    m_filterInfoLabel->setContentsMargins(0, 0, 6, 0);
    m_filterInfoLabel->setToolTip(QStringLiteral("当前选项卡可见行数 / 总行数"));
    // 信息标签固定宽度并置于行尾：避免宽度不足时被裁切
    filterRow->addWidget(m_filterInfoLabel);
    v->addLayout(filterRow);

    m_tabs = new QTabWidget(container);

    // 空数据引导：贴在当前表格的空白区域上
    m_emptyHint = new QLabel(m_tabs);
    m_emptyHint->setObjectName(QStringLiteral("emptyHint"));
    m_emptyHint->setAlignment(Qt::AlignCenter);
    m_emptyHint->setAttribute(Qt::WA_TransparentForMouseEvents, true);
    m_emptyHint->hide();

    m_summaryTable = makeTable(this, {QStringLiteral("主机/IP"), QStringLiteral("类别"),
                                      QStringLiteral("发现"), QStringLiteral("来源"),
                                      QStringLiteral("危险级别"), QStringLiteral("评分"),
                                      QStringLiteral("依据")});
    m_profileTable = makeTable(this, {QStringLiteral("类别"), QStringLiteral("检测项"),
                                      QStringLiteral("观测值"), QStringLiteral("结论"),
                                      QStringLiteral("危险级别"), QStringLiteral("建议")});
    m_subTable    = makeTable(this, {QStringLiteral("主机"), QStringLiteral("IP"), QStringLiteral("来源")});
    m_assetTable  = makeTable(this, {QStringLiteral("类别"), QStringLiteral("项目"), QStringLiteral("值")});
    m_cdnTable    = makeTable(this, {QStringLiteral("主机"), QStringLiteral("IP"),
                                     QStringLiteral("类别"), QStringLiteral("厂商"),
                                     QStringLiteral("CNAME"), QStringLiteral("源站候选"),
                                     QStringLiteral("置信度"), QStringLiteral("依据")});
    m_portTable   = makeTable(this, {QStringLiteral("主机"), QStringLiteral("端口"),
                                     QStringLiteral("服务"), QStringLiteral("Banner")});
    m_fingerTable = makeTable(this, {QStringLiteral("URL"), QStringLiteral("状态"), QStringLiteral("标题"),
                                     QStringLiteral("Server"), QStringLiteral("X-Powered-By"),
                                     QStringLiteral("指纹"), QStringLiteral("WAF"),
                                     QStringLiteral("漏洞线索(仅供参考)")});
    m_dirTable    = makeTable(this, {QStringLiteral("URL"), QStringLiteral("状态"),
                                     QStringLiteral("长度"), QStringLiteral("类型"),
                                     QStringLiteral("备注")});
    m_urlTable    = makeTable(this, {QStringLiteral("URL"), QStringLiteral("强度"),
                                     QStringLiteral("置信度"), QStringLiteral("状态"),
                                     QStringLiteral("类型"), QStringLiteral("长度"),
                                     QStringLiteral("来源")});
    m_endpointTable = makeTable(this, {QStringLiteral("URL"), QStringLiteral("方法"),
                                       QStringLiteral("来源"), QStringLiteral("状态"),
                                       QStringLiteral("参数"), QStringLiteral("风险"),
                                       QStringLiteral("备注")});

    // 总览列宽：类别 / 发现 / 来源是横向信息主体，末列「依据」自适应拉伸，
    // 否则默认均分会把「发现」压成省略号，失去可用性
    m_summaryTable->setColumnWidth(0, 130);
    m_summaryTable->setColumnWidth(1, 96);
    m_summaryTable->setColumnWidth(2, 260);
    m_summaryTable->setColumnWidth(3, 104);
    m_summaryTable->setColumnWidth(4, 84);
    m_summaryTable->setColumnWidth(5, 56);

    m_logView = new QPlainTextEdit(this);
    m_logView->setObjectName(QStringLiteral("logView"));
    m_logView->setReadOnly(true);
    m_logView->setMaximumBlockCount(5000);

    // ---- 站点画像页：评分条 + 逐项检测表 ----
    m_profileTab = new QWidget(container);
    auto *pv = new QVBoxLayout(m_profileTab);
    pv->setContentsMargins(0, 0, 0, 0);
    pv->setSpacing(0);

    auto *profileHead = new QWidget;
    auto *ph = new QHBoxLayout(profileHead);
    ph->setContentsMargins(12, 10, 12, 10);
    ph->setSpacing(10);
    m_profileScore = new QLabel(QStringLiteral("尚未执行 —— 勾选「站点画像体检」后开始收集"));
    m_profileScore->setObjectName(QStringLiteral("scoreBadge"));
    m_profileScore->setWordWrap(true);
    ph->addWidget(m_profileScore, 1);
    auto *legend = new QLabel(QStringLiteral("扣分规则：高危 -12 · 中危 -6 · 低危 -2"));
    legend->setObjectName(QStringLiteral("hintLabel"));
    ph->addWidget(legend, 0, Qt::AlignRight);
    pv->addWidget(profileHead);
    pv->addWidget(m_profileTable, 1);

    // 「总览」置于首个选项卡，便于第一时间查看高价值目标
    m_tabs->addTab(m_summaryTable, QStringLiteral("总览"));
    m_tabs->addTab(m_profileTab, QStringLiteral("画像"));
    m_tabs->addTab(m_subTable, QStringLiteral("子域名"));
    m_tabs->addTab(m_assetTable, QStringLiteral("资产"));
    m_tabs->addTab(m_cdnTable, QStringLiteral("CDN"));
    m_tabs->addTab(m_portTable, QStringLiteral("端口"));
    m_tabs->addTab(m_fingerTable, QStringLiteral("指纹"));
    m_tabs->addTab(m_dirTable, QStringLiteral("目录"));
    m_tabs->addTab(m_urlTable, QStringLiteral("线索"));
    m_tabs->addTab(m_endpointTable, QStringLiteral("暴露面"));
    m_tabs->addTab(m_logView, QStringLiteral("日志"));
    v->addWidget(m_tabs);

    // ---- 过滤栏交互 ----
    connect(m_filterEdit, &QLineEdit::textChanged, this, &MainWindow::applyResultFilter);
    connect(m_sourceCombo, &QComboBox::currentIndexChanged, this,
            &MainWindow::applyResultFilter);
    connect(m_severityCombo, &QComboBox::currentIndexChanged, this,
            &MainWindow::applyResultFilter);
    // 最低证据强度同时作用于结果展示：改变阈值即时刷新各表
    connect(m_minStrengthCombo, &QComboBox::currentIndexChanged, this,
            &MainWindow::applyResultFilter);
    connect(m_filterResetBtn, &QPushButton::clicked, this, [this]() {
        m_filterEdit->clear();
        m_sourceCombo->setCurrentIndex(0);
        m_severityCombo->setCurrentIndex(0);
        applyResultFilter();
    });
    connect(m_tabs, &QTabWidget::currentChanged, this, [this]() {
        refreshSourceOptions();
        applyResultFilter();
        updateEmptyHint();
    });
    return container;
}

void MainWindow::applyOptions(const EngineOptions &opt)
{
    m_targetEdit->setText(opt.rawTarget);
    m_cbProfile->setChecked(opt.doProfile);
    m_cbSub->setChecked(opt.doSubdomain);
    m_cbTakeover->setChecked(opt.doTakeover);
    m_cbCdn->setChecked(opt.doCdn);
    m_cbAsset->setChecked(opt.doAsset);
    m_cbPort->setChecked(opt.doPort);
    m_cbFinger->setChecked(opt.doFinger);
    m_cbDir->setChecked(opt.doDir);
    m_cbCrawl->setChecked(opt.doCrawl);
    m_cbExposure->setChecked(opt.doExposure);
    m_cbCtf->setChecked(opt.doCtf);
    m_threadsSpin->setValue(opt.threads);
    m_timeoutSpin->setValue(opt.timeoutMs);
    m_portSpecEdit->setText(opt.portSpec);
    m_subDictEdit->setText(opt.subdomainWordlist);
    m_dirDictEdit->setText(opt.dirWordlist);
    m_crawlPagesSpin->setValue(opt.crawlMaxPages);
    m_crawlDepthSpin->setValue(opt.crawlDepth);
    m_crawlExternalCheck->setChecked(opt.crawlExternal);
    m_demoCheck->setChecked(opt.demo);
    m_noiseCheck->setChecked(opt.noiseFilter);
    const int si = m_minStrengthCombo->findData(opt.minStrength);
    m_minStrengthCombo->setCurrentIndex(si >= 0 ? si : 0);
    m_icpApiEdit->setText(opt.icpApiUrl);
}

void MainWindow::collectOptions(EngineOptions &opt) const
{
    opt.rawTarget = m_targetEdit->text().trimmed();
    opt.doProfile = m_cbProfile->isChecked();
    opt.doSubdomain = m_cbSub->isChecked();
    opt.doTakeover = m_cbTakeover->isChecked();
    opt.doCdn = m_cbCdn->isChecked();
    opt.doAsset = m_cbAsset->isChecked();
    opt.doPort = m_cbPort->isChecked();
    opt.doFinger = m_cbFinger->isChecked();
    opt.doDir = m_cbDir->isChecked();
    opt.doCrawl = m_cbCrawl->isChecked();
    opt.doExposure = m_cbExposure->isChecked();
    opt.doCtf = m_cbCtf->isChecked();
    opt.threads = m_threadsSpin->value();
    opt.timeoutMs = m_timeoutSpin->value();
    opt.portSpec = m_portSpecEdit->text().trimmed();
    opt.subdomainWordlist = m_subDictEdit->text().trimmed();
    opt.dirWordlist = m_dirDictEdit->text().trimmed();
    opt.crawlMaxPages = m_crawlPagesSpin->value();
    opt.crawlDepth = m_crawlDepthSpin->value();
    opt.crawlExternal = m_crawlExternalCheck->isChecked();
    opt.demo = m_demoCheck->isChecked();
    opt.noiseFilter = m_noiseCheck->isChecked();
    opt.minStrength = m_minStrengthCombo->currentData().toInt();
    opt.icpApiUrl = m_icpApiEdit->text().trimmed();
}

void MainWindow::onStart()
{
    EngineOptions opt;
    collectOptions(opt);

    QString error;
    if (!ReconEngine::normalizeTarget(opt, &error)) {
        QMessageBox::warning(this, QStringLiteral("参数错误"), error);
        return;
    }

    if (!m_demoCheck->isChecked()) {
        const auto ret = QMessageBox::question(
            this, QStringLiteral("合法授权确认"),
            QStringLiteral("请确认你已获得对目标 \"%1\" 进行安全测试的合法授权。\n是否继续？")
                .arg(opt.host));
        if (ret != QMessageBox::Yes)
            return;
    }

    settings::save(opt);
    settings::setIcpApiUrl(opt.icpApiUrl);

    clearResults();
    m_targetLabel->setText(QStringLiteral("目标：%1").arg(opt.host));
    m_elapsed.start();
    m_elapsedLabel->setText(QStringLiteral("耗时：进行中"));
    m_tabs->setCurrentIndex(TabLog);  // 切到「运行日志」查看实时进度
    appendLog(QStringLiteral("info"), QStringLiteral("任务启动：%1").arg(opt.rawTarget));
    m_engine->start(opt);
}

void MainWindow::onStop()
{
    if (!m_engine->isRunning())
        return;
    appendLog(QStringLiteral("warn"), QStringLiteral("已发送停止请求，等待当前请求返回..."));
    m_engine->stop();
    m_stageLabel->setText(QStringLiteral("正在停止..."));
}

void MainWindow::onBrowseSubdomainDict()
{
    const QString f = QFileDialog::getOpenFileName(this, QStringLiteral("选择子域名字典"));
    if (!f.isEmpty())
        m_subDictEdit->setText(f);
}

void MainWindow::onBrowseDirDict()
{
    const QString f = QFileDialog::getOpenFileName(this, QStringLiteral("选择目录字典"));
    if (!f.isEmpty())
        m_dirDictEdit->setText(f);
}

void MainWindow::setBusy(bool busy)
{
    m_startBtn->setEnabled(!busy);
    m_stopBtn->setEnabled(busy);
    m_targetEdit->setEnabled(!busy);
}

void MainWindow::clearResults()
{
    m_summary.clear();
    m_profile = SiteProfile();
    m_subdomains.clear();
    m_ports.clear();
    m_fingerprints.clear();
    m_dirs.clear();
    m_urls.clear();
    m_whoisList.clear();
    m_icpList.clear();
    m_ipList.clear();
    m_cdnRecords.clear();
    m_endpoints.clear();

    for (QTableWidget *t : {m_summaryTable, m_profileTable, m_subTable, m_assetTable, m_cdnTable,
                            m_portTable, m_fingerTable, m_dirTable, m_urlTable, m_endpointTable})
        t->setRowCount(0);

    if (m_profileScore)
        m_profileScore->setText(QStringLiteral("尚未执行 —— 勾选「站点画像体检」后开始收集"));

    m_logView->clear();
    m_progress->setValue(0);
    if (m_elapsedLabel)
        m_elapsedLabel->setText(QStringLiteral("耗时：—"));
    updateTabTitles();
    applyResultFilter();
    updateEmptyHint();
}

void MainWindow::updateTabTitles()
{
    // 11 个选项卡在 1360 宽的窗口里放不下「名称 (数量)」，标签栏会退化成滚动箭头。
    // 标签保持短名保证一屏看全，数量写进 tooltip，并配合「x / y 行」提示查看。
    auto set = [this](int idx, const QString &name, const QString &tip, int n) {
        m_tabs->setTabText(idx, name);
        m_tabs->setTabToolTip(
            idx, n > 0 ? QStringLiteral("%1 · %2 条").arg(tip).arg(n) : tip);
    };

    set(TabSummary, QStringLiteral("总览"),
        QStringLiteral("优先级总览：跨模块聚合的高价值发现"), m_summary.size());
    set(TabProfile, QStringLiteral("画像"),
        QStringLiteral("站点画像：HTTP · TLS · DNS · 安全头 · Cookie 体检评分"),
        m_profile.checks.size());
    set(TabSub, QStringLiteral("子域名"), QStringLiteral("子域名枚举结果"), m_subdomains.size());
    set(TabAsset, QStringLiteral("资产"),
        QStringLiteral("资产信息：Whois · 备案 · IP 归属"),
        m_whoisList.size() + m_icpList.size() + m_ipList.size());
    set(TabCdn, QStringLiteral("CDN"), QStringLiteral("CDN / WAF 识别与源站候选"),
        m_cdnRecords.size());
    set(TabPort, QStringLiteral("端口"), QStringLiteral("端口与服务 Banner"), m_ports.size());
    set(TabFinger, QStringLiteral("指纹"), QStringLiteral("Web 指纹与漏洞线索"),
        m_fingerprints.size());
    set(TabDir, QStringLiteral("目录"), QStringLiteral("目录 / 敏感路径探测"), m_dirs.size());
    set(TabUrl, QStringLiteral("线索"), QStringLiteral("URL 线索：接口 · 密钥 · 信息泄露"),
        m_urls.size());
    set(TabEndpoint, QStringLiteral("暴露面"),
        QStringLiteral("接口 / 暴露面：Swagger · Actuator"), m_endpoints.size());
    m_tabs->setTabText(TabLog, QStringLiteral("日志"));
    m_tabs->setTabToolTip(TabLog, QStringLiteral("运行日志"));
}

QTableWidget *MainWindow::tableOfTab(int index) const
{
    switch (index) {
    case TabSummary:  return m_summaryTable;
    case TabProfile:  return m_profileTable;
    case TabSub:      return m_subTable;
    case TabAsset:    return m_assetTable;
    case TabCdn:      return m_cdnTable;
    case TabPort:     return m_portTable;
    case TabFinger:   return m_fingerTable;
    case TabDir:      return m_dirTable;
    case TabUrl:      return m_urlTable;
    case TabEndpoint: return m_endpointTable;
    default:          return nullptr;  // 运行日志
    }
}

void MainWindow::updateModuleCount()
{
    if (!m_moduleCountLabel)
        return;

    int selected = 0;
    for (QCheckBox *cb : {m_cbProfile, m_cbSub, m_cbCdn, m_cbAsset, m_cbPort, m_cbFinger,
                          m_cbDir, m_cbCrawl, m_cbExposure, m_cbCtf}) {
        if (cb && cb->isChecked())
            ++selected;
    }

    if (selected == 0)
        m_moduleCountLabel->setText(QStringLiteral("未选择模块 —— 至少勾选一项后再开始"));
    else
        m_moduleCountLabel->setText(QStringLiteral("已选择 %1 个模块 · 结果按强度分级展示")
                                        .arg(selected));
}

void MainWindow::updateEmptyHint()
{
    if (!m_emptyHint || !m_tabs)
        return;

    QTableWidget *table = tableOfTab(m_tabs->currentIndex());
    if (!table || table->rowCount() > 0) {
        m_emptyHint->hide();
        return;
    }

    QString text;
    switch (m_tabs->currentIndex()) {
    case TabSummary:
        text = QStringLiteral("还没有结果\n输入目标后点击「开始收集」，高价值发现会按评分汇总到这里");
        break;
    case TabProfile:
        text = QStringLiteral("站点画像待执行\n勾选「站点画像体检」可生成安全配置评分与逐项建议");
        break;
    default:
        text = QStringLiteral("当前选项卡暂无结果");
        break;
    }

    if (m_emptyHint->parentWidget() != table->viewport()) {
        m_emptyHint->setParent(table->viewport());
        table->viewport()->installEventFilter(this);
    }
    m_emptyHint->setText(text);
    m_emptyHint->setGeometry(table->viewport()->rect());
    m_emptyHint->show();
    m_emptyHint->raise();
}

void MainWindow::appendLog(const QString &level, const QString &text)
{
    const QString color = theme::logColor(level);
    const QString ts    = QTime::currentTime().toString(QStringLiteral("HH:mm:ss"));
    m_logView->appendHtml(QStringLiteral("<span style=\"color:#6b7280;\">[%1]</span> "
                                         "<span style=\"color:%2;\">%3</span>")
                              .arg(ts, color, text.toHtmlEscaped()));
}

void MainWindow::colorizeSeverity(QTableWidget *table, int column, int fromRow)
{
    if (!table || column < 0 || column >= table->columnCount())
        return;
    for (int r = qMax(0, fromRow); r < table->rowCount(); ++r)
    {
        QTableWidgetItem *item = table->item(r, column);
        if (!item)
            continue;
        const QString text = item->text().trimmed();
        const QColor  c    = theme::severityColor(text);
        if (!c.isValid())
            continue;
        item->setForeground(c);
        QFont f = item->font();
        f.setBold(text == QStringLiteral("高"));
        item->setFont(f);
    }
}

// ---------------- 主题 ----------------

void MainWindow::applyTheme()
{
    if (m_actDark)
        m_actDark->setChecked(theme::isDark());
    if (m_actLight)
        m_actLight->setChecked(!theme::isDark());

    // 调色板与样式表必须一起设置：只换样式表会让原生对话框（消息框、文件框）
    // 继续用系统浅色底，出现白底白字
    qApp->setPalette(theme::palette());
    qApp->setStyleSheet(theme::appStyleSheet());

    // 侧栏视口是自绘背景，QSS 管不到，需要跟着主题改调色板
    if (m_sideScroll && m_sideScroll->viewport()) {
        QPalette vp = m_sideScroll->viewport()->palette();
        vp.setColor(QPalette::Window,
                    QColor(theme::isDark() ? QStringLiteral("#0f1419")
                                           : QStringLiteral("#f4f6f8")));
        m_sideScroll->viewport()->setPalette(vp);
    }

    recolorResults();
    update();
}

void MainWindow::recolorResults()
{
    // 等级色随明暗变化（深色下用更亮的红/橙/蓝），切换后需按新配色重刷前景色
    colorizeSeverity(m_summaryTable, 4);
    colorizeSeverity(m_endpointTable, 5);
    colorizeSeverity(m_profileTable, 4);

    for (int r = 0; r < m_profileTable->rowCount(); ++r) {
        if (QTableWidgetItem *it = m_profileTable->item(r, 3))
            it->setForeground(theme::verdictColor(it->text()));
    }

    // 画像头部把评分色写进了富文本，重建一次即可（结构化数据仍在 m_profile 里）
    if (!m_profile.checks.isEmpty())
        onProfile(m_profile);
}

void MainWindow::onSwitchTheme(bool dark)
{
    theme::setMode(dark ? theme::Mode::Dark : theme::Mode::Light);
    settings::setUiTheme(dark ? QStringLiteral("dark") : QStringLiteral("light"));
    applyTheme();
    appendLog(QStringLiteral("info"),
              QStringLiteral("已切换到%1主题")
                  .arg(dark ? QStringLiteral("深色") : QStringLiteral("浅色")));
}

// ---------------- 引擎信号 ----------------

void MainWindow::onEngineStarted()
{
    setBusy(true);
    m_stageLabel->setText(QStringLiteral("任务执行中..."));
}

void MainWindow::onEngineFinished(bool ok, const QString &summary)
{
    setBusy(false);
    m_stageLabel->setText(summary);
    m_progress->setRange(0, 100);
    m_progress->setValue(ok ? 100 : 0);
    if (m_elapsed.isValid())
        m_elapsedLabel->setText(QStringLiteral("耗时：%1").arg(fmtDuration(m_elapsed.elapsed())));
    appendLog(ok ? QStringLiteral("ok") : QStringLiteral("warn"), summary);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onLog(const QString &level, const QString &text)
{
    appendLog(level, text);
}

void MainWindow::onStage(const QString &stage, int index, int count)
{
    m_stageLabel->setText(QStringLiteral("阶段 %1/%2：%3").arg(index).arg(count).arg(stage));
}

void MainWindow::onProgress(int done, int total)
{
    if (total <= 0) {
        m_progress->setRange(0, 0);
        return;
    }
    m_progress->setRange(0, total);
    m_progress->setValue(qBound(0, done, total));
}

void MainWindow::onSubdomains(const DomainAssetList &items)
{
    m_subdomains += items;
    m_subTable->setUpdatesEnabled(false);
    for (const DomainAsset &d : items)
        addRow(m_subTable, {d.host, d.ip.isEmpty() ? QStringLiteral("-") : d.ip, d.source});
    m_subTable->setUpdatesEnabled(true);
    m_subTable->resizeColumnToContents(0);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onWhois(const WhoisInfo &info)
{
    m_whoisList << info;
    refreshAssetTable();
}

void MainWindow::onIcp(const IcpInfo &info)
{
    m_icpList << info;
    refreshAssetTable();
}

void MainWindow::onIpLocation(const IpLocation &info)
{
    m_ipList << info;
    refreshAssetTable();
}

void MainWindow::refreshAssetTable()
{
    m_assetTable->setUpdatesEnabled(false);
    m_assetTable->setRowCount(0);

    for (const WhoisInfo &w : m_whoisList) {
        const QString cat = QStringLiteral("Whois");
        addRow(m_assetTable, {cat, QStringLiteral("域名"), w.domain});
        addRow(m_assetTable, {cat, QStringLiteral("注册商"), w.registrar});
        addRow(m_assetTable, {cat, QStringLiteral("注册人/单位"), w.registrant});
        addRow(m_assetTable, {cat, QStringLiteral("注册时间"), w.creationDate});
        addRow(m_assetTable, {cat, QStringLiteral("到期时间"), w.expiryDate});
        addRow(m_assetTable, {cat, QStringLiteral("更新时间"), w.updatedDate});
        addRow(m_assetTable, {cat, QStringLiteral("DNS 服务器"), w.nameServers});
        addRow(m_assetTable, {cat, QStringLiteral("域名状态"), w.status});
    }
    for (const IcpInfo &i : m_icpList) {
        const QString cat = QStringLiteral("备案");
        addRow(m_assetTable, {cat, QStringLiteral("域名"), i.domain});
        addRow(m_assetTable, {cat, QStringLiteral("备案号"), i.number});
        addRow(m_assetTable, {cat, QStringLiteral("主办单位"), i.company});
        addRow(m_assetTable, {cat, QStringLiteral("单位性质"), i.nature});
        addRow(m_assetTable, {cat, QStringLiteral("网站名称"), i.siteName});
        addRow(m_assetTable, {cat, QStringLiteral("审核时间"), i.auditDate});
    }
    for (const IpLocation &l : m_ipList) {
        const QString cat = QStringLiteral("IP归属");
        addRow(m_assetTable, {cat, QStringLiteral("IP"), l.ip});
        addRow(m_assetTable, {cat, QStringLiteral("国家/地区"), l.country});
        addRow(m_assetTable, {cat, QStringLiteral("省份"), l.region});
        addRow(m_assetTable, {cat, QStringLiteral("城市"), l.city});
        addRow(m_assetTable, {cat, QStringLiteral("运营商"), l.isp});
        addRow(m_assetTable, {cat, QStringLiteral("组织"), l.org});
        addRow(m_assetTable, {cat, QStringLiteral("ASN"), l.asn});
        addRow(m_assetTable, {cat, QStringLiteral("时区"), l.timezone});
    }

    m_assetTable->setUpdatesEnabled(true);
    m_assetTable->resizeColumnToContents(0);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onPorts(const PortResultList &items)
{
    m_ports += items;
    m_portTable->setUpdatesEnabled(false);
    for (const PortResult &p : items)
        addRow(m_portTable, {p.host, QString::number(p.port), p.service, p.banner});
    m_portTable->setUpdatesEnabled(true);
    m_portTable->resizeColumnToContents(1);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onFingerprints(const WebFingerprintList &items)
{
    m_fingerprints += items;
    m_fingerTable->setUpdatesEnabled(false);
    for (const WebFingerprint &f : items)
        addRow(m_fingerTable, {f.url, QString::number(f.statusCode), f.title, f.server, f.poweredBy,
                               f.technologies, f.waf, f.vulnHint});
    m_fingerTable->setUpdatesEnabled(true);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onDirs(const DirRecordList &items)
{
    m_dirs += items;
    m_dirTable->setUpdatesEnabled(false);
    for (const DirRecord &d : items)
        addRow(m_dirTable, {d.url, QString::number(d.statusCode), fmtSize(d.length),
                            d.contentType, d.note});
    m_dirTable->setUpdatesEnabled(true);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onUrls(const UrlRecordList &items)
{
    m_urls += items;
    m_urlTable->setUpdatesEnabled(false);
    const int startRow = m_urlTable->rowCount();
    for (const UrlRecord &u : items)
        addRow(m_urlTable, {u.url,
                            u.strength.isEmpty() ? QStringLiteral("信息") : u.strength,
                            u.confidence > 0 ? QString::number(u.confidence) : QStringLiteral("-"),
                            u.statusCode > 0 ? QString::number(u.statusCode)
                                             : QStringLiteral("-"),
                            u.contentType, fmtSize(u.length), u.source});
    colorizeSeverity(m_urlTable, 1, startRow);
    m_urlTable->setUpdatesEnabled(true);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onCdn(const CdnRecordList &items)
{
    m_cdnRecords += items;
    m_cdnTable->setUpdatesEnabled(false);
    for (const CdnRecord &c : items)
        addRow(m_cdnTable, {c.host, c.ip, c.category,
                            c.vendor.isEmpty() ? QStringLiteral("-") : c.vendor,
                            c.cname.isEmpty() ? QStringLiteral("-") : c.cname,
                            c.realIp.isEmpty() ? QStringLiteral("-") : c.realIp,
                            QString::number(c.confidence),
                            c.reason});
    m_cdnTable->setUpdatesEnabled(true);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onEndpoints(const ApiEndpointList &items)
{
    m_endpoints += items;
    m_endpointTable->setUpdatesEnabled(false);
    const int startRow = m_endpointTable->rowCount();
    for (const ApiEndpoint &e : items)
        addRow(m_endpointTable, {e.url, e.method, e.source,
                                 e.statusCode > 0 ? QString::number(e.statusCode)
                                                  : QStringLiteral("-"),
                                 e.params.isEmpty() ? QStringLiteral("-") : e.params,
                                 e.severity, e.note});
    colorizeSeverity(m_endpointTable, 5, startRow);
    m_endpointTable->setUpdatesEnabled(true);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onSummary(const AssetSummaryList &items)
{
    m_summary += items;
    m_summaryTable->setUpdatesEnabled(false);
    const int startRow = m_summaryTable->rowCount();
    for (const AssetSummary &s : items)
    {
        const QString host = s.host.isEmpty() ? s.ip : s.host;
        addRow(m_summaryTable, {host, s.category, s.value, s.source, s.severity,
                                QString::number(s.score), s.evidence});
    }
    colorizeSeverity(m_summaryTable, 4, startRow);
    m_summaryTable->setUpdatesEnabled(true);
    m_summaryTable->resizeColumnToContents(0);
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::onProfile(const SiteProfile &profile)
{
    m_profile = profile;

    m_profileTable->setUpdatesEnabled(false);
    m_profileTable->setRowCount(0);
    for (const SiteCheck &c : profile.checks)
        addRow(m_profileTable,
               {c.category, c.item, c.value, c.verdict, c.severity,
                c.advice.isEmpty() ? QStringLiteral("—") : c.advice});

    colorizeSeverity(m_profileTable, 4);
    // 结论列按语义着色，便于一眼扫出「缺失 / 异常」
    for (int r = 0; r < m_profileTable->rowCount(); ++r) {
        if (QTableWidgetItem *it = m_profileTable->item(r, 3)) {
            const QColor c = theme::verdictColor(it->text());
            it->setForeground(c);
            QFont f = it->font();
            f.setBold(it->text() == QStringLiteral("异常")
                      || it->text() == QStringLiteral("缺失"));
            it->setFont(f);
        }
    }
    m_profileTable->setUpdatesEnabled(true);

    for (int col : {0, 1, 3, 4})
        m_profileTable->resizeColumnToContents(col);

    // 观测值 / 建议是长文本列：观测值给足固定宽度（URL、响应头、证书链），
    // 剩余空间由末列「建议」自适应，避免观测值被压成「https://…」
    m_profileTable->setColumnWidth(2, 300);

    int high = 0, mid = 0, low = 0;
    for (const SiteCheck &c : profile.checks) {
        if (c.severity == QStringLiteral("高"))      ++high;
        else if (c.severity == QStringLiteral("中")) ++mid;
        else if (c.severity == QStringLiteral("低")) ++low;
    }

    if (m_profileScore) {
        const QString tone = theme::scoreText(profile.score);
        m_profileScore->setText(
            QStringLiteral("<span style=\"font-size:15px;color:%1;\">安全配置 %2 / 100 · %3 级</span>"
                           "<br/><span style=\"color:%9;font-weight:400;\">%4"
                           "（高危 %5 · 中危 %6 · 低危 %7，共 %8 项检测）</span>")
                .arg(tone)
                .arg(profile.score)
                .arg(profile.grade,
                     profile.headline.isEmpty() ? QStringLiteral("暂无结论") : profile.headline)
                .arg(high)
                .arg(mid)
                .arg(low)
                .arg(profile.checks.size())
                .arg(theme::mutedText()));
    }

    updateTabTitles();
    applyResultFilter();
}

// ---------------- 结果过滤 ----------------

void MainWindow::applyResultFilter()
{
    const bool severityActive = m_severityCombo->currentIndex() > 0;
    const int  minStrength    = m_minStrengthCombo->currentData().toInt();

    for (int ti = TabSummary; ti <= TabEndpoint; ++ti)
    {
        QTableWidget *table = tableOfTab(ti);
        if (!table)
            continue;

        const TabColumn cols = columnsOf(ti);

        for (int r = 0; r < table->rowCount(); ++r)
        {
            QStringList cells;
            cells.reserve(table->columnCount());
            for (int c = 0; c < table->columnCount(); ++c)
                cells << (table->item(r, c) ? table->item(r, c)->text() : QString());

            // 来源列（无来源列的表该项不适用）
            const QString source = (cols.source >= 0) ? cells.value(cols.source) : QString();

            // 风险等级：按各表的数据来源取等级文本
            QString severity;
            bool    severityMissing = false;
            if (ti == TabSummary || ti == TabProfile)
            {
                severity = cells.value(4);  // 「危险级别」列
            }
            else if (ti == TabEndpoint)
            {
                severity = cells.value(5);  // 「风险」列
            }
            else if (ti == TabDir)
            {
                if (r < m_dirs.size())
                    severity = m_dirs.at(r).severity;
                else
                    severityMissing = true;
            }
            else if (ti == TabFinger)
            {
                if (r < m_fingerprints.size())
                    severity = m_fingerprints.at(r).severity;
                else
                    severityMissing = true;
            }
            else if (ti == TabUrl)
            {
                // URL 表用「强度」列参与风险筛选：高/中/低/信息
                if (r < m_urls.size())
                {
                    const UrlRecord &u = m_urls.at(r);
                    severity = u.strength.isEmpty() ? QStringLiteral("信息") : u.strength;
                }
                else
                    severityMissing = true;
            }

            bool visible = passResultFilter(cells, source, severity);
            // 风险/强度筛选生效且取不到行号对应的数据时，按不通过处理
            if (severityMissing && (severityActive || minStrength > 0))
                visible = false;

            table->setRowHidden(r, !visible);
        }
    }

    // 刷新当前标签页「显示 x / y 行」
    QTableWidget *current = tableOfTab(m_tabs->currentIndex());
    if (current)
    {
        int visible = 0;
        for (int r = 0; r < current->rowCount(); ++r)
        {
            if (!current->isRowHidden(r))
                ++visible;
        }
        m_filterInfoLabel->setText(
            QStringLiteral("%1 / %2 行").arg(visible).arg(current->rowCount()));
    }
    else
    {
        m_filterInfoLabel->clear();
    }

    updateEmptyHint();
}

void MainWindow::refreshSourceOptions()
{
    const int tabIndex = m_tabs->currentIndex();
    const int srcCol   = columnsOf(tabIndex).source;
    QTableWidget *table = tableOfTab(tabIndex);

    QStringList values;
    if (srcCol >= 0 && table)
    {
        for (int r = 0; r < table->rowCount(); ++r)
        {
            const QString v =
                table->item(r, srcCol) ? table->item(r, srcCol)->text() : QString();
            if (!v.isEmpty() && !values.contains(v))
                values << v;
        }
        values.sort();
    }

    const QString keep = m_sourceCombo->currentText();

    m_sourceCombo->blockSignals(true);
    m_sourceCombo->clear();
    m_sourceCombo->addItem(QStringLiteral("全部来源"));
    for (const QString &v : values)
        m_sourceCombo->addItem(v);
    // 尽量保留用户当前选择（若该来源仍存在）
    const int idx = m_sourceCombo->findText(keep);
    m_sourceCombo->setCurrentIndex(idx >= 0 ? idx : 0);
    m_sourceCombo->blockSignals(false);
}

bool MainWindow::passResultFilter(const QStringList &cells, const QString &source,
                                  const QString &severity) const
{
    // 关键字：忽略大小写，任一单元格包含关键字即通过
    const QString kw = m_filterEdit->text().trimmed();
    if (!kw.isEmpty())
    {
        bool hit = false;
        for (const QString &c : cells)
        {
            if (c.contains(kw, Qt::CaseInsensitive))
            {
                hit = true;
                break;
            }
        }
        if (!hit)
            return false;
    }

    // 来源：非「全部来源」且提供了来源文本时按完全相等判定
    const QString srcSel = m_sourceCombo->currentText();
    if (!source.isEmpty() && srcSel != QStringLiteral("全部来源") && source != srcSel)
        return false;

    // 风险等级：非「全部风险」且提供了风险文本时按完全相等判定
    const QString sevSel = m_severityCombo->currentText();
    if (!severity.isEmpty() && m_severityCombo->currentIndex() > 0 && severity != sevSel)
        return false;

    // 最低证据强度：阈值判定（高=3/中=2/低=1/信息=0）。
    // 仅对带强度/风险等级的结果生效；空 severity（子域/资产/CDN/端口等纯资产表）不参与。
    // 该函数同时被 UI 表格过滤与 CSV/JSON 导出调用，故阈值在展示与导出中一致生效。
    const int minStrength = m_minStrengthCombo->currentData().toInt();
    if (minStrength > 0 && !severity.isEmpty() && severityLevelOf(severity) < minStrength)
        return false;

    return true;
}

// ---------------- 导出 ----------------

void MainWindow::onExportCsv()
{
    const QString file = QFileDialog::getSaveFileName(
        this, QStringLiteral("导出 CSV"), QStringLiteral("src-recon-result.csv"),
        QStringLiteral("CSV 文件 (*.csv)"));
    if (file.isEmpty())
        return;

    QFile f(file);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::warning(this, QStringLiteral("导出失败"), f.errorString());
        return;
    }

    QTextStream out(&f);
    out.setEncoding(QStringConverter::Utf8);
    out << QChar(0xFEFF);  // BOM，便于 Excel 正确识别 UTF-8

    auto section = [&out](const QString &title) {
        out << "\n# " << title << "\n";
    };

    section(QStringLiteral("优先级总览"));
    out << "主机/IP,类别,发现,来源,危险级别,评分,依据\n";
    for (const AssetSummary &s : m_summary)
    {
        const QStringList cells = {s.host.isEmpty() ? s.ip : s.host, s.category, s.value,
                                   s.source, s.severity, QString::number(s.score), s.evidence};
        if (!passResultFilter(cells, s.source, s.severity))
            continue;
        out << csvEscape(s.host.isEmpty() ? s.ip : s.host) << ',' << csvEscape(s.category) << ','
            << csvEscape(s.value) << ',' << csvEscape(s.source) << ',' << csvEscape(s.severity) << ','
            << s.score << ',' << csvEscape(s.evidence) << '\n';
    }

    section(QStringLiteral("站点画像"));
    out << "综合评分," << (m_profile.checks.isEmpty()
                               ? QStringLiteral("-")
                               : QStringLiteral("%1 / 100（%2 级）")
                                     .arg(m_profile.score)
                                     .arg(m_profile.grade))
        << '\n';
    out << "类别,检测项,观测值,结论,危险级别,建议\n";
    for (int r = 0; r < m_profileTable->rowCount(); ++r)
    {
        if (m_profileTable->isRowHidden(r))
            continue;
        QStringList cols;
        for (int c = 0; c < 6; ++c)
            cols << (m_profileTable->item(r, c) ? m_profileTable->item(r, c)->text() : QString());
        out << csvEscape(cols.at(0)) << ',' << csvEscape(cols.at(1)) << ','
            << csvEscape(cols.at(2)) << ',' << csvEscape(cols.at(3)) << ','
            << csvEscape(cols.at(4)) << ',' << csvEscape(cols.at(5)) << '\n';
    }

    section(QStringLiteral("子域名"));
    out << "主机,IP,来源\n";
    for (const DomainAsset &d : m_subdomains)
    {
        const QStringList cells = {d.host, d.ip, d.source};
        if (!passResultFilter(cells, d.source, QString()))
            continue;
        out << csvEscape(d.host) << ',' << csvEscape(d.ip) << ',' << csvEscape(d.source) << '\n';
    }

    section(QStringLiteral("资产信息"));
    out << "类别,项目,值\n";
    for (int r = 0; r < m_assetTable->rowCount(); ++r) {
        if (m_assetTable->isRowHidden(r))
            continue;
        QStringList cols;
        for (int c = 0; c < 3; ++c)
            cols << (m_assetTable->item(r, c) ? m_assetTable->item(r, c)->text() : QString());
        out << csvEscape(cols.at(0)) << ',' << csvEscape(cols.at(1)) << ',' << csvEscape(cols.at(2))
            << '\n';
    }

    section(QStringLiteral("开放端口"));
    out << "主机,端口,服务,Banner\n";
    for (const PortResult &p : m_ports)
    {
        const QStringList cells = {p.host, QString::number(p.port), p.service, p.banner};
        if (!passResultFilter(cells, QString(), QString()))
            continue;
        out << csvEscape(p.host) << ',' << p.port << ',' << csvEscape(p.service) << ','
            << csvEscape(p.banner) << '\n';
    }

    section(QStringLiteral("CDN / 资产"));
    out << "主机,IP,类别,厂商,CNAME,源站候选,置信度,依据\n";
    for (const CdnRecord &c : m_cdnRecords)
    {
        const QStringList cells = {c.host, c.ip, c.category, c.vendor, c.cname, c.realIp,
                                   QString::number(c.confidence), c.reason};
        if (!passResultFilter(cells, QString(), QString()))
            continue;
        out << csvEscape(c.host) << ',' << csvEscape(c.ip) << ',' << csvEscape(c.category) << ','
            << csvEscape(c.vendor) << ',' << csvEscape(c.cname) << ',' << csvEscape(c.realIp) << ','
            << c.confidence << ',' << csvEscape(c.reason) << '\n';
    }

    section(QStringLiteral("Web 指纹"));
    out << "URL,状态,标题,Server,X-Powered-By,指纹,WAF,漏洞线索(仅供参考),危险级别\n";
    for (const WebFingerprint &w : m_fingerprints)
    {
        const QStringList cells = {w.url, QString::number(w.statusCode), w.title, w.server,
                                   w.poweredBy, w.technologies, w.waf, w.vulnHint};
        if (!passResultFilter(cells, QString(), w.severity))
            continue;
        out << csvEscape(w.url) << ',' << w.statusCode << ',' << csvEscape(w.title) << ','
            << csvEscape(w.server) << ',' << csvEscape(w.poweredBy) << ','
            << csvEscape(w.technologies) << ',' << csvEscape(w.waf) << ','
            << csvEscape(w.vulnHint) << ',' << csvEscape(w.severity) << '\n';
    }

    section(QStringLiteral("目录探测"));
    out << "URL,状态,长度,类型,备注,危险级别\n";
    for (const DirRecord &d : m_dirs)
    {
        const QStringList cells = {d.url, QString::number(d.statusCode), QString::number(d.length),
                                   d.contentType, d.note};
        if (!passResultFilter(cells, QString(), d.severity))
            continue;
        out << csvEscape(d.url) << ',' << d.statusCode << ',' << d.length << ','
            << csvEscape(d.contentType) << ',' << csvEscape(d.note) << ','
            << csvEscape(d.severity) << '\n';
    }

    section(QStringLiteral("URL"));
    out << "URL,强度,置信度,状态,类型,长度,来源\n";
    for (const UrlRecord &u : m_urls)
    {
        const QString strength = u.strength.isEmpty() ? QStringLiteral("信息") : u.strength;
        const QStringList cells = {u.url, strength, QString::number(u.confidence),
                                   QString::number(u.statusCode), u.contentType,
                                   QString::number(u.length), u.source};
        if (!passResultFilter(cells, u.source, strength))
            continue;
        out << csvEscape(u.url) << ',' << csvEscape(strength) << ',' << u.confidence << ','
            << u.statusCode << ',' << csvEscape(u.contentType) << ','
            << u.length << ',' << csvEscape(u.source) << '\n';
    }

    section(QStringLiteral("接口/暴露面"));
    out << "URL,方法,来源,状态,参数,风险,备注\n";
    for (const ApiEndpoint &e : m_endpoints)
    {
        const QStringList cells = {e.url, e.method, e.source, QString::number(e.statusCode),
                                   e.params, e.severity, e.note};
        if (!passResultFilter(cells, e.source, e.severity))
            continue;
        out << csvEscape(e.url) << ',' << csvEscape(e.method) << ',' << csvEscape(e.source) << ','
            << e.statusCode << ',' << csvEscape(e.params) << ',' << csvEscape(e.severity) << ','
            << csvEscape(e.note) << '\n';
    }

    f.close();
    QMessageBox::information(this, QStringLiteral("导出完成"), QStringLiteral("已导出：%1").arg(file));
}

void MainWindow::onExportJson()
{
    const QString file = QFileDialog::getSaveFileName(
        this, QStringLiteral("导出 JSON"), QStringLiteral("src-recon-result.json"),
        QStringLiteral("JSON 文件 (*.json)"));
    if (file.isEmpty())
        return;

    QJsonObject root;
    root.insert(QStringLiteral("tool"), QStringLiteral("SRCRecon"));

    QJsonArray summaryArr;
    for (const AssetSummary &s : m_summary)
    {
        const QStringList cells = {s.host.isEmpty() ? s.ip : s.host, s.category, s.value,
                                   s.source, s.severity, QString::number(s.score), s.evidence};
        if (!passResultFilter(cells, s.source, s.severity))
            continue;
        summaryArr.append(QJsonObject{{QStringLiteral("host"), s.host},
                                      {QStringLiteral("ip"), s.ip},
                                      {QStringLiteral("category"), s.category},
                                      {QStringLiteral("value"), s.value},
                                      {QStringLiteral("source"), s.source},
                                      {QStringLiteral("severity"), s.severity},
                                      {QStringLiteral("score"), s.score},
                                      {QStringLiteral("evidence"), s.evidence}});
    }
    root.insert(QStringLiteral("summary"), summaryArr);

    // 站点画像：评分 + 逐项检测
    QJsonArray checkArr;
    for (int r = 0; r < m_profileTable->rowCount(); ++r)
    {
        if (m_profileTable->isRowHidden(r))
            continue;
        QStringList cols;
        for (int c = 0; c < 6; ++c)
            cols << (m_profileTable->item(r, c) ? m_profileTable->item(r, c)->text() : QString());
        checkArr.append(QJsonObject{{QStringLiteral("category"), cols.at(0)},
                                    {QStringLiteral("item"), cols.at(1)},
                                    {QStringLiteral("value"), cols.at(2)},
                                    {QStringLiteral("verdict"), cols.at(3)},
                                    {QStringLiteral("severity"), cols.at(4)},
                                    {QStringLiteral("advice"), cols.at(5)}});
    }
    root.insert(QStringLiteral("siteProfile"),
                QJsonObject{{QStringLiteral("url"), m_profile.url},
                            {QStringLiteral("score"), m_profile.score},
                            {QStringLiteral("grade"), m_profile.grade},
                            {QStringLiteral("headline"), m_profile.headline},
                            {QStringLiteral("checks"), checkArr}});

    QJsonArray subs;
    for (const DomainAsset &d : m_subdomains)
    {
        const QStringList cells = {d.host, d.ip, d.source};
        if (!passResultFilter(cells, d.source, QString()))
            continue;
        subs.append(QJsonObject{{QStringLiteral("host"), d.host},
                                {QStringLiteral("ip"), d.ip},
                                {QStringLiteral("source"), d.source}});
    }
    root.insert(QStringLiteral("subdomains"), subs);

    QJsonArray whoisArr;
    for (const WhoisInfo &w : m_whoisList)
    {
        const QStringList cells = {QStringLiteral("Whois"), w.domain, w.registrar, w.registrant,
                                   w.creationDate, w.expiryDate, w.nameServers, w.status};
        if (!passResultFilter(cells, QString(), QString()))
            continue;
        whoisArr.append(QJsonObject{
            {QStringLiteral("domain"), w.domain}, {QStringLiteral("registrar"), w.registrar},
            {QStringLiteral("registrant"), w.registrant},
            {QStringLiteral("creationDate"), w.creationDate},
            {QStringLiteral("expiryDate"), w.expiryDate},
            {QStringLiteral("nameServers"), w.nameServers}, {QStringLiteral("status"), w.status}});
    }
    root.insert(QStringLiteral("whois"), whoisArr);

    QJsonArray icpArr;
    for (const IcpInfo &i : m_icpList)
    {
        const QStringList cells = {QStringLiteral("备案"), i.domain, i.number, i.company,
                                   i.nature, i.siteName, i.auditDate};
        if (!passResultFilter(cells, QString(), QString()))
            continue;
        icpArr.append(QJsonObject{{QStringLiteral("domain"), i.domain},
                                  {QStringLiteral("number"), i.number},
                                  {QStringLiteral("company"), i.company},
                                  {QStringLiteral("nature"), i.nature},
                                  {QStringLiteral("siteName"), i.siteName},
                                  {QStringLiteral("auditDate"), i.auditDate}});
    }
    root.insert(QStringLiteral("icp"), icpArr);

    QJsonArray ipArr;
    for (const IpLocation &l : m_ipList)
    {
        const QStringList cells = {QStringLiteral("IP归属"), l.ip,      l.country, l.region,
                                   l.city,                  l.isp,    l.org,     l.asn,
                                   l.timezone};
        if (!passResultFilter(cells, QString(), QString()))
            continue;
        ipArr.append(QJsonObject{{QStringLiteral("ip"), l.ip},
                                 {QStringLiteral("country"), l.country},
                                 {QStringLiteral("region"), l.region},
                                 {QStringLiteral("city"), l.city},
                                 {QStringLiteral("isp"), l.isp},
                                 {QStringLiteral("org"), l.org},
                                 {QStringLiteral("asn"), l.asn},
                                 {QStringLiteral("timezone"), l.timezone}});
    }
    root.insert(QStringLiteral("ipLocation"), ipArr);

    QJsonArray portsArr;
    for (const PortResult &p : m_ports)
    {
        const QStringList cells = {p.host, QString::number(p.port), p.service, p.banner};
        if (!passResultFilter(cells, QString(), QString()))
            continue;
        portsArr.append(QJsonObject{{QStringLiteral("host"), p.host},
                                    {QStringLiteral("port"), p.port},
                                    {QStringLiteral("service"), p.service},
                                    {QStringLiteral("banner"), p.banner}});
    }
    root.insert(QStringLiteral("ports"), portsArr);

    QJsonArray cdnArr;
    for (const CdnRecord &c : m_cdnRecords)
    {
        const QStringList cells = {c.host, c.ip, c.category, c.vendor, c.cname, c.realIp,
                                   QString::number(c.confidence), c.reason};
        if (!passResultFilter(cells, QString(), QString()))
            continue;
        cdnArr.append(QJsonObject{{QStringLiteral("host"), c.host},
                                  {QStringLiteral("ip"), c.ip},
                                  {QStringLiteral("category"), c.category},
                                  {QStringLiteral("vendor"), c.vendor},
                                  {QStringLiteral("cname"), c.cname},
                                  {QStringLiteral("realIp"), c.realIp},
                                  {QStringLiteral("confidence"), c.confidence},
                                  {QStringLiteral("reason"), c.reason}});
    }
    root.insert(QStringLiteral("cdn"), cdnArr);

    QJsonArray fingerArr;
    for (const WebFingerprint &w : m_fingerprints)
    {
        const QStringList cells = {w.url, QString::number(w.statusCode), w.title, w.server,
                                   w.poweredBy, w.technologies, w.waf, w.vulnHint};
        if (!passResultFilter(cells, QString(), w.severity))
            continue;
        fingerArr.append(QJsonObject{{QStringLiteral("url"), w.url},
                                     {QStringLiteral("status"), w.statusCode},
                                     {QStringLiteral("title"), w.title},
                                     {QStringLiteral("server"), w.server},
                                     {QStringLiteral("poweredBy"), w.poweredBy},
                                     {QStringLiteral("technologies"), w.technologies},
                                     {QStringLiteral("waf"), w.waf},
                                     {QStringLiteral("vulnHint"), w.vulnHint},
                                     {QStringLiteral("severity"), w.severity}});
    }
    root.insert(QStringLiteral("fingerprints"), fingerArr);

    QJsonArray dirArr;
    for (const DirRecord &d : m_dirs)
    {
        const QStringList cells = {d.url, QString::number(d.statusCode), QString::number(d.length),
                                   d.contentType, d.note};
        if (!passResultFilter(cells, QString(), d.severity))
            continue;
        dirArr.append(QJsonObject{{QStringLiteral("url"), d.url},
                                  {QStringLiteral("status"), d.statusCode},
                                  {QStringLiteral("length"), d.length},
                                  {QStringLiteral("contentType"), d.contentType},
                                  {QStringLiteral("note"), d.note},
                                  {QStringLiteral("severity"), d.severity}});
    }
    root.insert(QStringLiteral("directories"), dirArr);

    QJsonArray urlArr;
    for (const UrlRecord &u : m_urls)
    {
        const QString strength = u.strength.isEmpty() ? QStringLiteral("信息") : u.strength;
        const QStringList cells = {u.url, strength, QString::number(u.confidence),
                                   QString::number(u.statusCode), u.contentType,
                                   QString::number(u.length), u.source};
        if (!passResultFilter(cells, u.source, strength))
            continue;
        urlArr.append(QJsonObject{{QStringLiteral("url"), u.url},
                                  {QStringLiteral("strength"), strength},
                                  {QStringLiteral("confidence"), u.confidence},
                                  {QStringLiteral("status"), u.statusCode},
                                  {QStringLiteral("contentType"), u.contentType},
                                  {QStringLiteral("length"), u.length},
                                  {QStringLiteral("source"), u.source}});
    }
    root.insert(QStringLiteral("urls"), urlArr);

    QJsonArray endpointArr;
    for (const ApiEndpoint &e : m_endpoints)
    {
        const QStringList cells = {e.url, e.method, e.source, QString::number(e.statusCode),
                                   e.params, e.severity, e.note};
        if (!passResultFilter(cells, e.source, e.severity))
            continue;
        endpointArr.append(QJsonObject{{QStringLiteral("url"), e.url},
                                       {QStringLiteral("method"), e.method},
                                       {QStringLiteral("source"), e.source},
                                       {QStringLiteral("status"), e.statusCode},
                                       {QStringLiteral("params"), e.params},
                                       {QStringLiteral("severity"), e.severity},
                                       {QStringLiteral("note"), e.note}});
    }
    root.insert(QStringLiteral("endpoints"), endpointArr);

    QFile f(file);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::warning(this, QStringLiteral("导出失败"), f.errorString());
        return;
    }
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    f.close();
    QMessageBox::information(this, QStringLiteral("导出完成"), QStringLiteral("已导出：%1").arg(file));
}

void MainWindow::onAbout()
{
    // 颜色交给主题：深色下不能再用 #5b6b7c / #c0392b 这类暗色
    const QString accent = theme::isDark() ? QStringLiteral("#5aa9ff")
                                           : QStringLiteral("#2b6cb0");
    const QString warn   = theme::isDark() ? QStringLiteral("#ff8b6b")
                                           : QStringLiteral("#c0392b");

    QMessageBox::about(
        this, QStringLiteral("关于 SRCRecon"),
        QStringLiteral(
            "<h3 style=\"margin:0 0 2px 0;\">SRCRecon "
            "<span style=\"color:%2;\">v%1</span></h3>"
            "<p style=\"color:%3;margin:0 0 10px 0;\">"
            "基于 Qt6 / C++17 的多线程信息收集客户端 · 深色 / 浅色主题可切换</p>"

            "<p style=\"margin:0 0 2px 0;\"><b>站点体检</b></p>"
            "<ul style=\"margin:0 0 8px 18px;\">"
            "<li>站点画像 —— 连通性与重定向、TLS 协议与证书（有效期 / 域名匹配 / 证书链）、"
            "安全响应头逐项评估、Cookie 属性审计、DNS 记录（A/AAAA/CNAME/MX/NS/TXT、"
            "SPF/DMARC、泛解析）、OPTIONS 与 CORS、robots/sitemap/security.txt、页面与第三方资源画像，"
            "并给出 0-100 安全配置评分与修复建议</li>"
            "</ul>"

            "<p style=\"margin:0 0 2px 0;\"><b>基础资产</b></p>"
            "<ul style=\"margin:0 0 8px 18px;\">"
            "<li>子域名枚举 —— 证书透明日志（crt.sh）+ 字典 DNS 爆破，含泛解析检测</li>"
            "<li>子域名接管检测 —— CNAME 链比对 50 余个易接管云服务（GitHub Pages / S3 / "
            "Azure / Heroku / Netlify 等）并抓页面确认资源是否未认领，命中即可被抢注控制</li>"
            "<li>CDN / WAF 识别 —— CNAME 链与响应头签名判定厂商，评估源站候选并聚合资产</li>"
            "<li>基础信息 —— Whois、ICP 备案、IP 归属地</li>"
            "<li>端口与服务 —— 按 IP 聚合去重，常见端口 / 自定义范围，Banner 指纹识别</li>"
            "</ul>"

            "<p style=\"margin:0 0 2px 0;\"><b>探测与发现</b></p>"
            "<ul style=\"margin:0 0 8px 18px;\">"
            "<li>Web 指纹 —— 标题、Server、中间件、CMS、框架、WAF 与版本漏洞线索（仅供参考）</li>"
            "<li>目录与敏感路径 —— 内置约 360 条字典 + 软 404 指纹过滤；命中后自动二次探测："
            "源码 / 配置的备份副本（.bak / ~ / .swp / .zip）与已发现目录的下一层</li>"
            "<li>接口与暴露面 —— Swagger / OpenAPI 解析、Actuator、.env 等敏感文件与表单参数；"
            "Git 仓库泄露时进一步解析 .git/index 还原源码文件清单、.git/config 提取远程仓库地址</li>"
            "<li>优先级总览 —— 融合端口 / 指纹 / 敏感路径 / 接口 / 接管风险，按危险级别与评分排序</li>"
            "</ul>"

            "<p style=\"margin:0 0 2px 0;\"><b>内容分析</b></p>"
            "<ul style=\"margin:0 0 8px 18px;\">"
            "<li>爬虫与 JS 扫描 —— 提取接口路径、请求参数名、硬编码凭据、SourceMap 与信息泄露线索</li>"
            "<li>CTF 初步侦查 —— flag 特征（含 base64）、注释提示、隐藏字段，78 条敏感路径 + "
            "robots.txt / sitemap.xml 扩散探测，403/401 标注「存在但受限」</li>"
            "</ul>"

            "<p style=\"margin:0 0 2px 0;\"><b>信噪控制</b></p>"
            "<ul style=\"margin:0 0 8px 18px;\">"
            "<li>智能降噪 —— 剔除第三方统计 / 公共 CDN、占位示例、模板变量与静态资源噪声</li>"
            "<li>证据强度分级 —— 每条线索标注强度（高 / 中 / 低 / 信息）与置信度（0–100），"
            "「最低证据强度」作为全局阈值，贯穿收集、展示与导出</li>"
            "</ul>"

            "<p style=\"color:%4;margin-top:10px;\">仅限用于已获得合法授权的安全测试与 SRC 众测场景，"
            "请勿对未授权目标使用。</p>")
            .arg(QApplication::applicationVersion())
            .arg(accent)
            .arg(theme::mutedText())
            .arg(warn));
}

} // namespace src
