#include "core/ReconEngine.h"

#include <QHostAddress>
#include <QStringList>

#include "core/AssetRank.h"
#include "core/NetUtil.h"
#include "modules/AssetInfoModule.h"
#include "modules/CdnModule.h"
#include "modules/CrawlerModule.h"
#include "modules/DirScanModule.h"
#include "modules/ExposureModule.h"
#include "modules/CtfModule.h"
#include "modules/PortScanModule.h"
#include "modules/SiteProfileModule.h"
#include "modules/SubdomainModule.h"
#include "modules/TakeoverModule.h"
#include "modules/WebFingerModule.h"

namespace src {

ReconEngine::ReconEngine(QObject *parent)
    : QObject(parent), m_pool(std::make_unique<QThreadPool>())
{
    m_modules << std::make_shared<SiteProfileModule>()
              << std::make_shared<SubdomainModule>()
              << std::make_shared<CdnModule>()
              << std::make_shared<TakeoverModule>()
              << std::make_shared<AssetInfoModule>()
              << std::make_shared<PortScanModule>()
              << std::make_shared<WebFingerModule>()
              << std::make_shared<DirScanModule>()
              << std::make_shared<CrawlerModule>()
              << std::make_shared<ExposureModule>()
              << std::make_shared<CtfModule>();
}

ReconEngine::~ReconEngine()
{
    m_cancel.store(true);
    if (m_runner.joinable())
        m_runner.join();
    m_pool->waitForDone();
}

bool ReconEngine::normalizeTarget(EngineOptions &opt, QString *error)
{
    const QString raw = opt.rawTarget.trimmed();
    if (raw.isEmpty()) {
        if (error) *error = QStringLiteral("请输入目标域名、IP 或 URL");
        return false;
    }

    QString scheme;
    QString rest = raw;
    const int schemePos = rest.indexOf(QStringLiteral("://"));
    if (schemePos > 0) {
        scheme = rest.left(schemePos).toLower();
        rest = rest.mid(schemePos + 3);
    }

    QString path;
    const int slashPos = rest.indexOf(QLatin1Char('/'));
    if (slashPos >= 0) {
        path = rest.mid(slashPos);
        rest = rest.left(slashPos);
    }

    QString port;
    if (!rest.contains(QLatin1Char(']'))) {
        const int colonPos = rest.lastIndexOf(QLatin1Char(':'));
        if (colonPos > 0) {
            port = rest.mid(colonPos + 1);
            rest = rest.left(colonPos);
        }
    }

    const QString host = rest.trimmed().toLower();
    if (host.isEmpty()) {
        if (error) *error = QStringLiteral("无法解析目标主机名");
        return false;
    }

    opt.host = host;

    QHostAddress addr;
    opt.isIp = addr.setAddress(host);

    if (scheme != QLatin1String("http") && scheme != QLatin1String("https"))
        scheme = QStringLiteral("http");

    QString base = scheme + QStringLiteral("://") + host;
    if (!port.isEmpty())
        base += QLatin1Char(':') + port;
    base += path;
    opt.baseUrl = base;

    if (opt.isIp && !port.isEmpty()) {
        opt.portSpec = port;  // 用户显式指定端口时，端口扫描范围默认取该端口
    }
    return true;
}

bool ReconEngine::isModuleEnabled(const QString &id, const EngineOptions &opt)
{
    if (id == QLatin1String("profile"))   return opt.doProfile;
    if (id == QLatin1String("subdomain")) return opt.doSubdomain;
    if (id == QLatin1String("cdn"))       return opt.doCdn;
    if (id == QLatin1String("takeover"))  return opt.doTakeover;
    if (id == QLatin1String("asset"))     return opt.doAsset;
    if (id == QLatin1String("port"))      return opt.doPort;
    if (id == QLatin1String("finger"))    return opt.doFinger;
    if (id == QLatin1String("dir"))       return opt.doDir;
    if (id == QLatin1String("crawl"))     return opt.doCrawl;
    if (id == QLatin1String("exposure"))  return opt.doExposure;
    if (id == QLatin1String("ctf"))       return opt.doCtf;
    return false;
}

void ReconEngine::start(const EngineOptions &opt)
{
    if (m_running.load())
        return;

    if (m_runner.joinable())
        m_runner.join();

    m_cancel.store(false);
    m_running.store(true);

    m_pool->waitForDone();
    m_pool->setMaxThreadCount(qBound(1, opt.threads, 512));

    EngineOptions copy = opt;
    m_runner = std::thread(&ReconEngine::runPipeline, this, copy);
}

void ReconEngine::stop()
{
    m_cancel.store(true);
}

void ReconEngine::runPipeline(EngineOptions opt)
{
    ReconState state;
    // 清空上一轮累积结果，避免多次运行互相污染
    m_ports.clear();
    m_fingerprints.clear();
    m_dirs.clear();
    m_endpoints.clear();
    m_cdn.clear();

    // 预置根目标，保证即使关闭子域名枚举，后续模块仍以根目标为起点
    const QString rootIp = opt.isIp ? opt.host : NetUtil::resolveFirst(opt.host);
    state.addHost(opt.host, rootIp, QStringLiteral("主域名"));
    if (!opt.baseUrl.isEmpty())
    {
        state.addWebTarget(opt.baseUrl);
        state.addAliveWeb(opt.baseUrl);
    }

    ModuleContext ctx;
    ctx.opt = &opt;
    ctx.pool = m_pool.get();
    ctx.cancelFlag = &m_cancel;
    ctx.state = &state;

    ctx.log = [this](const QString &level, const QString &text) {
        emit logMessage(level, text);
    };
    ctx.progress = [this](int done, int total) { emit progressChanged(done, total); };
    ctx.addSubdomains = [this](const DomainAssetList &v) {
        if (!v.isEmpty()) emit subdomainsFound(v);
    };
    ctx.addWhois    = [this](const WhoisInfo &v) { emit whoisFound(v); };
    ctx.addIcp      = [this](const IcpInfo &v) { emit icpFound(v); };
    ctx.addIpLocation = [this](const IpLocation &v) { emit ipLocationFound(v); };
    ctx.addPorts    = [this](const PortResultList &v) {
        m_ports += v;
        if (!v.isEmpty()) emit portsFound(v);
    };
    ctx.addFingerprints = [this](const WebFingerprintList &v) {
        m_fingerprints += v;
        if (!v.isEmpty()) emit fingerprintsFound(v);
    };
    ctx.addDirs = [this](const DirRecordList &v) {
        m_dirs += v;
        if (!v.isEmpty()) emit dirsFound(v);
    };
    ctx.addUrls = [this](const UrlRecordList &v) {
        if (!v.isEmpty()) emit urlsFound(v);
    };
    ctx.addCdn = [this](const CdnRecordList &v) {
        m_cdn += v;
        if (!v.isEmpty()) emit cdnFound(v);
    };
    ctx.addEndpoints = [this](const ApiEndpointList &v) {
        m_endpoints += v;
        if (!v.isEmpty()) emit endpointsFound(v);
    };
    ctx.addSummary = [this](const AssetSummaryList &v) {
        if (!v.isEmpty()) emit summaryFound(v);
    };
    ctx.addProfile = [this, &state](const SiteProfile &p) {
        state.setSiteChecks(p.url, p.checks);
        emit profileFound(p);
    };

    emit logMessage(QStringLiteral("info"),
                    QStringLiteral("目标：%1（%2），线程数 %3，超时 %4 ms%5")
                        .arg(opt.host)
                        .arg(opt.isIp ? QStringLiteral("IP") : QStringLiteral("域名"))
                        .arg(opt.threads)
                        .arg(opt.timeoutMs)
                        .arg(opt.demo ? QStringLiteral("，演示模式") : QString()));

    emit started();

    QVector<std::shared_ptr<IReconModule>> queue;
    for (const auto &m : m_modules) {
        if (isModuleEnabled(m->id(), opt))
            queue << m;
    }

    if (queue.isEmpty()) {
        emit logMessage(QStringLiteral("warn"), QStringLiteral("未选择任何收集模块"));
    }

    int index = 0;
    for (const auto &m : queue) {
        if (m_cancel.load())
            break;

        ++index;
        emit stageChanged(m->displayName(), index, queue.size());
        emit progressChanged(0, 1);
        emit logMessage(QStringLiteral("info"),
                        QStringLiteral("=== [%1/%2] %3 ===")
                            .arg(index)
                            .arg(queue.size())
                            .arg(m->displayName()));

        try {
            m->run(ctx);
        } catch (const std::exception &e) {
            emit logMessage(QStringLiteral("error"),
                            QStringLiteral("模块 %1 执行异常：%2")
                                .arg(m->displayName(), QString::fromUtf8(e.what())));
        }
    }

    // 汇总「IP -> 虚拟主机 / 端口」资产聚合记录（依赖前述模块填充的共享状态）
    if (opt.doCdn)
        ctx.addCdn(CdnModule::buildAggregation(state));

    // 合并全部发现，生成按评分降序的「优先级总览」
    ctx.addSummary(AssetRank::build(state, m_ports, m_fingerprints, m_dirs, m_endpoints, m_cdn));

    emit progressChanged(1, 1);

    const bool ok = !m_cancel.load();
    emit finished(ok, ok ? QStringLiteral("信息收集任务完成")
                         : QStringLiteral("信息收集任务已取消"));
    m_running.store(false);
}

} // namespace src
