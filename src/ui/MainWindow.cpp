#include "ui/MainWindow.h"

#include <QApplication>
#include <QBrush>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFont>
#include <QFormLayout>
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
    static const int cols[9] = {3, 2, -1, -1, -1, -1, -1, 6, 2};
    if (tabIndex < 0 || tabIndex >= 9)
        return -1;
    return cols[tabIndex];
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), m_engine(new ReconEngine(this))
{
    // 标题随应用版本动态生成，避免与 applicationVersion 不一致
    setWindowTitle(QStringLiteral("SRCRecon · SRC 信息收集工具 v%1")
                       .arg(QApplication::applicationVersion()));
    resize(1400, 860);
    setStyleSheet(theme::appStyleSheet());

    buildMenu();
    buildUi();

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

    m_targetLabel = new QLabel(QStringLiteral("目标：—"));
    m_targetLabel->setObjectName(QStringLiteral("statusHint"));
    m_targetLabel->setMaximumWidth(300);

    m_elapsedLabel = new QLabel(QStringLiteral("耗时：—"));
    m_elapsedLabel->setObjectName(QStringLiteral("statusHint"));

    m_progress = new QProgressBar;
    m_progress->setFixedWidth(220);
    m_progress->setRange(0, 100);
    m_progress->setValue(0);
    m_progress->setTextVisible(true);

    statusBar()->addWidget(m_stageLabel, 1);
    statusBar()->addPermanentWidget(m_targetLabel);
    statusBar()->addPermanentWidget(m_elapsedLabel);
    statusBar()->addPermanentWidget(m_progress);
}

QWidget *MainWindow::buildSidePanel()
{
    auto *panel = new QWidget;
    auto *v = new QVBoxLayout(panel);
    v->setContentsMargins(10, 10, 10, 10);
    v->setSpacing(10);

    // ---- 目标 ----
    auto *targetBox = new QGroupBox(QStringLiteral("目标"));
    auto *tv = new QVBoxLayout(targetBox);
    m_targetEdit = new QLineEdit;
    m_targetEdit->setPlaceholderText(QStringLiteral("example.com / 1.2.3.4 / https://x.com:8443"));
    tv->addWidget(m_targetEdit);
    auto *tip = new QLabel(QStringLiteral("支持域名、IP 或完整 URL"));
    tip->setStyleSheet(QStringLiteral("color:#888;font-size:11px;"));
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

    m_cbSub = new QCheckBox(QStringLiteral("子域名枚举（证书日志 + 字典）"));
    m_cbSub->setToolTip(QStringLiteral("通过 crt.sh 证书透明日志与字典 DNS 爆破发现子域名，含泛解析检测"));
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

    addSection(QStringLiteral("基础资产"));
    for (QCheckBox *cb : {m_cbSub, m_cbCdn, m_cbAsset})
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

    m_threadsSpin = new QSpinBox;
    m_threadsSpin->setRange(1, 512);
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
    m_crawlPagesSpin->setRange(1, 5000);
    form->addRow(QStringLiteral("爬虫页数上限"), m_crawlPagesSpin);

    m_crawlDepthSpin = new QSpinBox;
    m_crawlDepthSpin->setRange(0, 6);
    form->addRow(QStringLiteral("爬虫深度"), m_crawlDepthSpin);

    m_crawlExternalCheck = new QCheckBox(QStringLiteral("跟随站外链接"));
    m_crawlExternalCheck->setToolTip(QStringLiteral("默认只抓取同域链接，开启后会跟随其他域名的链接（范围会明显扩大）"));
    form->addRow(QString(), m_crawlExternalCheck);

    m_noiseCheck = new QCheckBox(QStringLiteral("智能降噪（剔除第三方 · 占位 · 静态资源）"));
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

    auto *btnRow = new QHBoxLayout;
    btnRow->setSpacing(8);
    m_startBtn = new QPushButton(QStringLiteral("开始收集"));
    m_startBtn->setObjectName(QStringLiteral("primaryBtn"));
    m_startBtn->setMinimumHeight(36);
    m_stopBtn = new QPushButton(QStringLiteral("停止"));
    m_stopBtn->setObjectName(QStringLiteral("dangerBtn"));
    m_stopBtn->setMinimumHeight(36);
    btnRow->addWidget(m_startBtn, 2);
    btnRow->addWidget(m_stopBtn, 1);
    v->addLayout(btnRow);
    v->addStretch();

    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setWidget(panel);
    scroll->setMinimumWidth(340);
    return scroll;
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
    m_filterEdit->setToolTip(QStringLiteral("对当前选项卡内所有列做包含匹配，仅影响展示与导出"));
    filterRow->addWidget(m_filterEdit, 2);

    m_sourceCombo = new QComboBox;
    m_sourceCombo->addItem(QStringLiteral("全部来源"));
    m_sourceCombo->setMinimumWidth(130);
    m_sourceCombo->setToolTip(QStringLiteral("按来源筛选，例如爬虫页面 / JS接口 / 敏感信息 / CTF-flag"));
    filterRow->addWidget(m_sourceCombo);

    m_severityCombo = new QComboBox;
    m_severityCombo->addItem(QStringLiteral("全部风险"));
    m_severityCombo->addItem(QStringLiteral("高"));
    m_severityCombo->addItem(QStringLiteral("中"));
    m_severityCombo->addItem(QStringLiteral("低"));
    m_severityCombo->addItem(QStringLiteral("信息"));
    m_severityCombo->setMinimumWidth(100);
    m_severityCombo->setToolTip(QStringLiteral("按风险 / 证据强度等级精确筛选"));
    filterRow->addWidget(m_severityCombo);

    m_filterResetBtn = new QPushButton(QStringLiteral("重置筛选"));
    m_filterResetBtn->setToolTip(QStringLiteral("清空关键字、来源与风险条件"));
    filterRow->addWidget(m_filterResetBtn);

    m_filterInfoLabel = new QLabel(QStringLiteral("显示 0 / 0 行"));
    m_filterInfoLabel->setObjectName(QStringLiteral("hintLabel"));
    filterRow->addWidget(m_filterInfoLabel);
    filterRow->addStretch();
    v->addLayout(filterRow);

    m_tabs = new QTabWidget(container);

    m_summaryTable = makeTable(this, {QStringLiteral("主机/IP"), QStringLiteral("类别"),
                                      QStringLiteral("发现"), QStringLiteral("来源"),
                                      QStringLiteral("危险级别"), QStringLiteral("评分"),
                                      QStringLiteral("依据")});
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

    m_logView = new QPlainTextEdit(this);
    m_logView->setObjectName(QStringLiteral("logView"));
    m_logView->setReadOnly(true);
    m_logView->setMaximumBlockCount(5000);

    // 「优先级总览」置于首个选项卡，便于第一时间查看高价值目标
    m_tabs->addTab(m_summaryTable, QStringLiteral("优先级总览"));
    m_tabs->addTab(m_subTable, QStringLiteral("子域名"));
    m_tabs->addTab(m_assetTable, QStringLiteral("资产信息"));
    m_tabs->addTab(m_cdnTable, QStringLiteral("CDN / 资产"));
    m_tabs->addTab(m_portTable, QStringLiteral("端口"));
    m_tabs->addTab(m_fingerTable, QStringLiteral("Web 指纹"));
    m_tabs->addTab(m_dirTable, QStringLiteral("目录探测"));
    m_tabs->addTab(m_urlTable, QStringLiteral("URL / 线索"));
    m_tabs->addTab(m_endpointTable, QStringLiteral("接口 / 暴露面"));
    m_tabs->addTab(m_logView, QStringLiteral("运行日志"));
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
    });
    return container;
}

void MainWindow::applyOptions(const EngineOptions &opt)
{
    m_targetEdit->setText(opt.rawTarget);
    m_cbSub->setChecked(opt.doSubdomain);
    m_cbCdn->setChecked(opt.doCdn);
    m_cbAsset->setChecked(opt.doAsset);
    m_cbPort->setChecked(opt.doPort);
    m_cbFinger->setChecked(opt.doFinger);
    m_cbDir->setChecked(opt.doDir);
    m_cbCrawl->setChecked(opt.doCrawl);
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
    opt.doSubdomain = m_cbSub->isChecked();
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
    m_tabs->setCurrentIndex(9);  // 切到「运行日志」查看实时进度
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

    for (QTableWidget *t : {m_summaryTable, m_subTable, m_assetTable, m_cdnTable, m_portTable,
                            m_fingerTable, m_dirTable, m_urlTable, m_endpointTable})
        t->setRowCount(0);

    m_logView->clear();
    m_progress->setValue(0);
    if (m_elapsedLabel)
        m_elapsedLabel->setText(QStringLiteral("耗时：—"));
    updateTabTitles();
    applyResultFilter();
}

void MainWindow::updateTabTitles()
{
    // 数量为 0 时不显示括注，保持标签栏干净
    auto title = [](const QString &name, int n) {
        return n > 0 ? QStringLiteral("%1 (%2)").arg(name).arg(n) : name;
    };
    m_tabs->setTabText(0, title(QStringLiteral("优先级总览"), m_summary.size()));
    m_tabs->setTabText(1, title(QStringLiteral("子域名"), m_subdomains.size()));
    m_tabs->setTabText(2, title(QStringLiteral("资产信息"),
                                m_whoisList.size() + m_icpList.size() + m_ipList.size()));
    m_tabs->setTabText(3, title(QStringLiteral("CDN / 资产"), m_cdnRecords.size()));
    m_tabs->setTabText(4, title(QStringLiteral("端口"), m_ports.size()));
    m_tabs->setTabText(5, title(QStringLiteral("Web 指纹"), m_fingerprints.size()));
    m_tabs->setTabText(6, title(QStringLiteral("目录探测"), m_dirs.size()));
    m_tabs->setTabText(7, title(QStringLiteral("URL / 线索"), m_urls.size()));
    m_tabs->setTabText(8, title(QStringLiteral("接口 / 暴露面"), m_endpoints.size()));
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

// ---------------- 结果过滤 ----------------

void MainWindow::applyResultFilter()
{
    const QVector<QTableWidget *> tables = {m_summaryTable, m_subTable, m_assetTable, m_cdnTable,
                                            m_portTable, m_fingerTable, m_dirTable, m_urlTable,
                                            m_endpointTable};
    const bool severityActive = m_severityCombo->currentIndex() > 0;
    const int  minStrength    = m_minStrengthCombo->currentData().toInt();

    for (int ti = 0; ti < tables.size(); ++ti)
    {
        QTableWidget *table = tables.at(ti);
        const int srcCol = sourceColumnOf(ti);

        for (int r = 0; r < table->rowCount(); ++r)
        {
            QStringList cells;
            cells.reserve(table->columnCount());
            for (int c = 0; c < table->columnCount(); ++c)
                cells << (table->item(r, c) ? table->item(r, c)->text() : QString());

            // 来源列（无来源列的表该项不适用）
            const QString source = (srcCol >= 0) ? cells.value(srcCol) : QString();

            // 风险等级：仅总览 / 接口 / 目录 / 指纹可判定，其余表不参与
            QString severity;
            bool    severityMissing = false;
            if (table == m_summaryTable)
                severity = cells.value(4);  // 「危险级别」列
            else if (table == m_endpointTable)
                severity = cells.value(5);  // 「风险」列
            else if (table == m_dirTable)
            {
                if (r < m_dirs.size())
                    severity = m_dirs.at(r).severity;
                else
                    severityMissing = true;
            }
            else if (table == m_fingerTable)
            {
                if (r < m_fingerprints.size())
                    severity = m_fingerprints.at(r).severity;
                else
                    severityMissing = true;
            }
            else if (table == m_urlTable)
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
    const int tabIndex = m_tabs->currentIndex();
    if (tabIndex >= 0 && tabIndex < tables.size())
    {
        QTableWidget *table = tables.at(tabIndex);
        int visible = 0;
        for (int r = 0; r < table->rowCount(); ++r)
        {
            if (!table->isRowHidden(r))
                ++visible;
        }
        m_filterInfoLabel->setText(
            QStringLiteral("显示 %1 / %2 行").arg(visible).arg(table->rowCount()));
    }
    else
    {
        m_filterInfoLabel->clear();
    }
}

void MainWindow::refreshSourceOptions()
{
    const QVector<QTableWidget *> tables = {m_summaryTable, m_subTable, m_assetTable, m_cdnTable,
                                            m_portTable, m_fingerTable, m_dirTable, m_urlTable,
                                            m_endpointTable};

    const int tabIndex = m_tabs->currentIndex();
    const int srcCol   = sourceColumnOf(tabIndex);

    QStringList values;
    if (srcCol >= 0 && tabIndex < tables.size())
    {
        QTableWidget *table = tables.at(tabIndex);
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
    QMessageBox::about(
        this, QStringLiteral("关于 SRCRecon"),
        QStringLiteral(
            "<h3 style=\"margin:0 0 2px 0;\">SRCRecon "
            "<span style=\"color:#2b6cb0;\">v%1</span></h3>"
            "<p style=\"color:#5b6b7c;margin:0 0 10px 0;\">"
            "基于 Qt6 / C++17 的多线程信息收集客户端</p>"

            "<p style=\"margin:0 0 2px 0;\"><b>基础资产</b></p>"
            "<ul style=\"margin:0 0 8px 18px;\">"
            "<li>子域名枚举 —— 证书透明日志（crt.sh）+ 字典 DNS 爆破，含泛解析检测</li>"
            "<li>CDN / WAF 识别 —— CNAME 链与响应头签名判定厂商，评估源站候选并聚合资产</li>"
            "<li>基础信息 —— Whois、ICP 备案、IP 归属地</li>"
            "<li>端口与服务 —— 按 IP 聚合去重，常见端口 / 自定义范围，Banner 指纹识别</li>"
            "</ul>"

            "<p style=\"margin:0 0 2px 0;\"><b>探测与发现</b></p>"
            "<ul style=\"margin:0 0 8px 18px;\">"
            "<li>Web 指纹 —— 标题、Server、中间件、CMS、框架、WAF 与版本漏洞线索（仅供参考）</li>"
            "<li>目录与敏感路径 —— 内置约 360 条字典，含软 404 / 通配响应内容指纹过滤</li>"
            "<li>接口与暴露面 —— Swagger / OpenAPI 解析、Actuator、.git/.env 等敏感文件与表单参数</li>"
            "<li>优先级总览 —— 融合端口 / 指纹 / 敏感路径 / 接口等发现，按危险级别与评分排序</li>"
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

            "<p style=\"color:#c0392b;margin-top:10px;\">仅限用于已获得合法授权的安全测试与 SRC 众测场景，"
            "请勿对未授权目标使用。</p>")
            .arg(QApplication::applicationVersion()));
}

} // namespace src
