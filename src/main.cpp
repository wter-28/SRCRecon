#include <QApplication>
#include <QFont>

#include "core/Settings.h"
#include "core/Types.h"
#include "ui/MainWindow.h"
#include "ui/Theme.h"

// 版本号由 CMakeLists 的 project(VERSION) 注入，避免多处硬编码导致不一致
#ifndef SRC_RECON_VERSION
#define SRC_RECON_VERSION "0.0.0"
#endif

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("SRCRecon"));
    QApplication::setApplicationDisplayName(QStringLiteral("SRCRecon"));
    QApplication::setOrganizationName(QStringLiteral("SRCRecon"));
    QApplication::setApplicationVersion(QStringLiteral(SRC_RECON_VERSION));

    // 注册自定义类型，保证跨线程队列信号可以正常投递
    qRegisterMetaType<src::DomainAsset>("src::DomainAsset");
    qRegisterMetaType<src::WhoisInfo>("src::WhoisInfo");
    qRegisterMetaType<src::IcpInfo>("src::IcpInfo");
    qRegisterMetaType<src::IpLocation>("src::IpLocation");
    qRegisterMetaType<src::PortResult>("src::PortResult");
    qRegisterMetaType<src::WebFingerprint>("src::WebFingerprint");
    qRegisterMetaType<src::DirRecord>("src::DirRecord");
    qRegisterMetaType<src::UrlRecord>("src::UrlRecord");
    qRegisterMetaType<src::CdnRecord>("src::CdnRecord");
    qRegisterMetaType<src::AssetSummary>("src::AssetSummary");
    qRegisterMetaType<src::SiteCheck>("src::SiteCheck");
    qRegisterMetaType<src::SiteCheckList>("src::SiteCheckList");
    qRegisterMetaType<src::SiteProfile>("src::SiteProfile");
    qRegisterMetaType<src::DomainAssetList>("src::DomainAssetList");
    qRegisterMetaType<src::PortResultList>("src::PortResultList");
    qRegisterMetaType<src::WebFingerprintList>("src::WebFingerprintList");
    qRegisterMetaType<src::DirRecordList>("src::DirRecordList");
    qRegisterMetaType<src::UrlRecordList>("src::UrlRecordList");
    qRegisterMetaType<src::CdnRecordList>("src::CdnRecordList");
    qRegisterMetaType<src::ApiEndpointList>("src::ApiEndpointList");
    qRegisterMetaType<src::AssetSummaryList>("src::AssetSummaryList");

    QFont font = app.font();
    font.setFamily(QStringLiteral("Microsoft YaHei UI"));
    font.setPointSize(10);
    app.setFont(font);

    // 主题在创建窗口前应用：样式表与调色板一起设置，原生对话框才不会白底白字
    src::theme::setMode(src::settings::uiTheme() == QLatin1String("light")
                            ? src::theme::Mode::Light
                            : src::theme::Mode::Dark);
    app.setPalette(src::theme::palette());
    app.setStyleSheet(src::theme::appStyleSheet());

    src::MainWindow window;
    window.show();

    return app.exec();
}
