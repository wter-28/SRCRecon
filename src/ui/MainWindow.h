#pragma once

#include <QElapsedTimer>
#include <QMainWindow>
#include <QVector>

#include "core/EngineOptions.h"
#include "core/Types.h"

class QLineEdit;
class QSpinBox;
class QCheckBox;
class QPushButton;
class QComboBox;
class QTabWidget;
class QTableWidget;
class QPlainTextEdit;
class QProgressBar;
class QScrollArea;
class QLabel;
class QAction;
class QCloseEvent;

namespace src {

class ReconEngine;

/// 主窗口：左侧参数配置，右侧分页展示各类收集结果
class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;
    bool eventFilter(QObject *obj, QEvent *event) override;

private slots:
    void onStart();
    void onStop();
    void onBrowseSubdomainDict();
    void onBrowseDirDict();
    void onExportCsv();
    void onExportJson();
    void onAbout();
    void onSwitchTheme(bool dark);

    void onEngineStarted();
    void onEngineFinished(bool ok, const QString &summary);
    void onLog(const QString &level, const QString &text);
    void onStage(const QString &stage, int index, int count);
    void onProgress(int done, int total);

    void onSubdomains(const src::DomainAssetList &items);
    void onWhois(const src::WhoisInfo &info);
    void onIcp(const src::IcpInfo &info);
    void onIpLocation(const src::IpLocation &info);
    void onPorts(const src::PortResultList &items);
    void onFingerprints(const src::WebFingerprintList &items);
    void onDirs(const src::DirRecordList &items);
    void onUrls(const src::UrlRecordList &items);
    void onCdn(const src::CdnRecordList &items);
    void onEndpoints(const src::ApiEndpointList &items);
    void onSummary(const src::AssetSummaryList &items);
    void onProfile(const src::SiteProfile &profile);

private:
    void buildUi();
    void buildMenu();
    QWidget *buildSidePanel();
    QWidget *buildResultTabs();

    void collectOptions(EngineOptions &opt) const;
    void applyOptions(const EngineOptions &opt);
    void setBusy(bool busy);
    void clearResults();
    void updateTabTitles();
    void refreshAssetTable();
    void updateModuleCount();
    void updateEmptyHint();
    QTableWidget *tableOfTab(int index) const;
    void appendLog(const QString &level, const QString &text);
    /// 按强度/风险文本给指定列的单元格着色（从 fromRow 起，便于增量调用）
    void colorizeSeverity(QTableWidget *table, int column, int fromRow = 0);
    /// 重新应用主题：调色板 + 样式表 + 已有着色（等级色随主题明暗变化）
    void applyTheme();
    /// 主题切换后按新配色重绘等级列与画像结论列
    void recolorResults();

    // 结果过滤：关键字 / 来源类别 / 风险等级
    void applyResultFilter();
    void refreshSourceOptions();
    // 结果过滤判定口径（供表格过滤与导出共用）：空来源 / 空风险表示该项不限制
    bool passResultFilter(const QStringList &cells, const QString &source,
                          const QString &severity) const;

    // 输入控件
    QLineEdit *m_targetEdit = nullptr;
    QCheckBox *m_demoCheck = nullptr;
    QCheckBox *m_cbProfile = nullptr;
    QCheckBox *m_cbSub = nullptr;
    QCheckBox *m_cbTakeover = nullptr;
    QCheckBox *m_cbCdn = nullptr;
    QCheckBox *m_cbAsset = nullptr;
    QCheckBox *m_cbPort = nullptr;
    QCheckBox *m_cbFinger = nullptr;
    QCheckBox *m_cbDir = nullptr;
    QCheckBox *m_cbCrawl = nullptr;
    QCheckBox *m_cbExposure = nullptr;
    QCheckBox *m_cbCtf = nullptr;
    QSpinBox *m_threadsSpin = nullptr;
    QSpinBox *m_timeoutSpin = nullptr;
    QLineEdit *m_portSpecEdit = nullptr;
    QLineEdit *m_subDictEdit = nullptr;
    QLineEdit *m_dirDictEdit = nullptr;
    QSpinBox *m_crawlPagesSpin = nullptr;
    QSpinBox *m_crawlDepthSpin = nullptr;
    QCheckBox *m_crawlExternalCheck = nullptr;
    QLineEdit *m_icpApiEdit = nullptr;
    QCheckBox *m_noiseCheck = nullptr;
    QComboBox *m_minStrengthCombo = nullptr;  // 最低证据强度阈值
    QPushButton *m_startBtn = nullptr;
    QPushButton *m_stopBtn = nullptr;

    // 结果控件
    QTabWidget *m_tabs = nullptr;
    QTableWidget *m_summaryTable = nullptr;
    QTableWidget *m_profileTable = nullptr;
    QWidget *m_profileTab = nullptr;
    QLabel *m_profileScore = nullptr;
    QScrollArea *m_sideScroll = nullptr;
    QLabel *m_moduleCountLabel = nullptr;
    QLabel *m_emptyHint = nullptr;
    QTableWidget *m_subTable = nullptr;
    QTableWidget *m_assetTable = nullptr;
    QTableWidget *m_cdnTable = nullptr;
    QTableWidget *m_portTable = nullptr;
    QTableWidget *m_fingerTable = nullptr;
    QTableWidget *m_dirTable = nullptr;
    QTableWidget *m_urlTable = nullptr;
    QTableWidget *m_endpointTable = nullptr;
    QPlainTextEdit *m_logView = nullptr;

    QLabel *m_stageLabel = nullptr;
    QLabel *m_targetLabel = nullptr;
    QLabel *m_elapsedLabel = nullptr;
    QProgressBar *m_progress = nullptr;
    QElapsedTimer m_elapsed;

    // 结果过滤栏控件
    QLineEdit *m_filterEdit = nullptr;
    QComboBox *m_sourceCombo = nullptr;
    QComboBox *m_severityCombo = nullptr;
    QPushButton *m_filterResetBtn = nullptr;
    QLabel *m_filterInfoLabel = nullptr;

    ReconEngine *m_engine = nullptr;

    // 视图菜单中的主题项
    QAction *m_actDark = nullptr;
    QAction *m_actLight = nullptr;

    // 结构化结果数据（同时用于表格展示与导出）
    AssetSummaryList   m_summary;
    SiteProfile        m_profile;
    DomainAssetList    m_subdomains;
    CdnRecordList      m_cdnRecords;
    PortResultList     m_ports;
    WebFingerprintList m_fingerprints;
    DirRecordList      m_dirs;
    UrlRecordList      m_urls;
    ApiEndpointList    m_endpoints;
    QVector<WhoisInfo> m_whoisList;
    QVector<IcpInfo>   m_icpList;
    QVector<IpLocation> m_ipList;
};

} // namespace src
