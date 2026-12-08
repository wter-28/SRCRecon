#include "modules/TakeoverModule.h"

#include <QFutureSynchronizer>
#include <QMutex>
#include <QMutexLocker>
#include <QSet>
#include <QStringList>
#include <QThreadPool>
#include <QtConcurrent/QtConcurrentRun>

#include <atomic>

#include "core/AssetRank.h"
#include "core/DnsQuery.h"
#include "core/NetUtil.h"

namespace src {

namespace {

/// 一个易接管服务的特征：CNAME 后缀 + 厂商名 + 「未认领」页面特征串（小写）
struct VendorFp
{
    const char *suffix;
    const char *vendor;
    const char *marker;
};

/// 只收录「资源未创建时会返回固定提示页」或「指向后完全受第三方控制」的服务。
/// marker 为空表示该服务没有稳定的未认领特征，只能提示人工确认。
const VendorFp kVendors[] = {
    // GitHub / GitLab 类
    {"github.io", "GitHub Pages", "there isn't a github pages site here"},
    {"githubusercontent.com", "GitHub", ""},
    {"gitlab.io", "GitLab Pages", ""},
    {"bitbucket.io", "Bitbucket", "repository not found"},
    {"readthedocs.io", "Read the Docs", "unknown to read the docs"},
    {"gitbook.io", "GitBook", ""},

    // AWS
    {"s3.amazonaws.com", "AWS S3", "nosuchbucket"},
    {"s3-website", "AWS S3 静态站点", "nosuchbucket"},
    {"elasticbeanstalk.com", "AWS Elastic Beanstalk", ""},
    {"cloudfront.net", "AWS CloudFront", ""},

    // Azure
    {"azurewebsites.net", "Azure App Service", "web app not found"},
    {"cloudapp.azure.com", "Azure 云应用", "this site is unavailable"},
    {"trafficmanager.net", "Azure Traffic Manager", ""},
    {"blob.core.windows.net", "Azure Blob 存储", "blobnotfound"},
    {"azureedge.net", "Azure CDN", ""},

    // 其他 PaaS / 托管
    {"herokuapp.com", "Heroku", "no such app"},
    {"herokudns.com", "Heroku", "no such app"},
    {"netlify.app", "Netlify", "not found - request id"},
    {"netlify.com", "Netlify", ""},
    {"vercel.app", "Vercel", "deployment_not_found"},
    {"vercel-dns.com", "Vercel", ""},
    {"surge.sh", "Surge.sh", "project not found"},
    {"pages.dev", "Cloudflare Pages", ""},
    {"workers.dev", "Cloudflare Workers", ""},
    {"fly.dev", "Fly.io", ""},
    {"onrender.com", "Render", ""},
    {"pantheonsite.io", "Pantheon", "the gods are wise"},
    {"webflow.io", "Webflow", ""},
    {"firebaseapp.com", "Firebase", ""},
    {"web.app", "Firebase Hosting", ""},
    {"storage.googleapis.com", "Google Cloud Storage", "nosuchbucket"},
    {"cloudfunctions.net", "Google Cloud Functions", ""},
    {"digitaloceanspaces.com", "DigitalOcean Spaces", "nosuchbucket"},
    {"linodeobjects.com", "Linode 对象存储", "nosuchkey"},

    // SaaS 建站 / 工单 / 帮助中心
    {"myshopify.com", "Shopify", "sorry, this shop is currently unavailable"},
    {"tumblr.com", "Tumblr", "whatever you were looking for doesn't live here"},
    {"ghost.io", "Ghost", "the thing you were looking for is no longer here"},
    {"zendesk.com", "Zendesk", "help center closed"},
    {"statuspage.io", "Statuspage", ""},
    {"unbouncepages.com", "Unbounce", "the requested url was not found"},
    {"freshdesk.com", "Freshdesk", ""},
    {"helpscoutdocs.com", "Help Scout", ""},
    {"uservoice.com", "UserVoice", ""},
    {"teamwork.com", "Teamwork", ""},
    {"desk.com", "Desk", ""},
    {"cargocollective.com", "Cargo", ""},
    {"readme.io", "ReadMe", ""},
    {"ngrok.io", "ngrok", ""},
    {"ngrok-free.app", "ngrok", ""},
};

/// 目标是否属于某个后缀（允许完全相等，也允许 a.b.github.io 这类多级子域）
bool matchSuffix(const QString &target, const QString &suffix)
{
    return target == suffix || target.endsWith(QLatin1Char('.') + suffix);
}

/// 在 CNAME 链中从末端往前找厂商：末级 CNAME 才真正决定页面由谁托管
const VendorFp *vendorOf(const QStringList &chain)
{
    for (int i = chain.size() - 1; i >= 0; --i)
    {
        const QString t = chain.at(i).toLower().trimmed();
        if (t.isEmpty())
            continue;
        for (const VendorFp &v : kVendors)
        {
            if (matchSuffix(t, QString::fromLatin1(v.suffix)))
                return &v;
        }
    }
    return nullptr;
}

/// 抓取页面正文（只取前 8 KB，够判定特征串）
QString fetchBody(const QString &host, int timeoutMs, int *status = nullptr)
{
    for (const QString &scheme : {QStringLiteral("https"), QStringLiteral("http")})
    {
        const QString url = QStringLiteral("%1://%2/").arg(scheme, host);
        const HttpResponse res = NetUtil::httpRequest(url, timeoutMs);
        if (res.statusCode > 0)
        {
            if (status)
                *status = res.statusCode;
            return QString::fromUtf8(res.body.left(8192)).toLower();
        }
    }
    if (status)
        *status = 0;
    return QString();
}

} // namespace

void TakeoverModule::run(ModuleContext &ctx)
{
    const EngineOptions &o = *ctx.opt;

    if (o.demo)
    {
        AssetSummary s;
        s.host     = QStringLiteral("blog.example.com");
        s.ip       = QStringLiteral("185.199.108.153");
        s.category = QStringLiteral("接管风险");
        s.value    = QStringLiteral("blog.example.com → GitHub Pages");
        s.source   = QStringLiteral("接管检测");
        s.severity = QStringLiteral("高");
        s.score    = AssetRank::scoreOf(s.severity, s.category);
        s.evidence = QStringLiteral("CNAME 指向 example-blog.github.io；页面返回「There isn't a "
                                    "GitHub Pages site here」，仓库未创建，可被抢注");
        if (ctx.state)
            ctx.state->addFinding(s);

        ctx.progress(1, 1);
        ctx.ok(QStringLiteral("接管检测完成：发现 1 个可接管子域名（演示数据）"));
        return;
    }

    // 候选主机：前序模块发现的主机 + 根目标本身
    QStringList hosts;
    if (ctx.state)
    {
        for (const ReconState::HostEntry &e : ctx.state->hosts())
            hosts << e.host;
    }
    if (!o.host.isEmpty() && !hosts.contains(o.host))
        hosts.prepend(o.host);
    hosts.removeAll(QString());
    hosts.removeDuplicates();

    if (hosts.isEmpty())
    {
        ctx.warn(QStringLiteral("没有可检测的主机，跳过接管检测"));
        return;
    }

    // 只对解析到云服务的记录做页面抓取，上限防止目标过多时请求爆炸
    const int cap = qMin(hosts.size(), 300);
    if (hosts.size() > cap)
    {
        ctx.warn(QStringLiteral("主机 %1 个，超出上限 %2，仅检测前 %2 个")
                     .arg(hosts.size()).arg(cap));
        hosts = hosts.mid(0, cap);
    }

    ctx.info(QStringLiteral("接管检测：待检查主机 %1 个").arg(hosts.size()));

    QMutex mtx;
    std::atomic<int> done{0};
    int risky = 0;  // 高 / 中危数量，用于收尾日志
    const int total = hosts.size();

    QFutureSynchronizer<void> sync;
    for (const QString &host : hosts)
    {
        sync.addFuture(QtConcurrent::run(ctx.pool, [&, host]() {
            if (ctx.isCancelled())
                return;

            // CNAME 链：优先复用 CDN 模块已解析的结果，否则自己查一次
            QStringList chain;
            if (ctx.state)
            {
                for (const ReconState::HostEntry &e : ctx.state->hosts())
                {
                    if (e.host == host && !e.cnameChain.isEmpty())
                    {
                        chain = e.cnameChain;
                        break;
                    }
                }
            }
            if (chain.isEmpty())
                chain = DnsQuery::values(host, QStringLiteral("CNAME"),
                                         qMin(3000, o.timeoutMs));
            chain.removeAll(QString());

            const int d = ++done;
            if (d % 5 == 0 || d == total)
                ctx.progress(d, total);

            if (chain.isEmpty())
                return;  // 没有 CNAME 就不存在「指向他人资源」的接管面

            const VendorFp *v = vendorOf(chain);
            if (!v)
                return;

            int status = 0;
            const QString body = fetchBody(host, o.timeoutMs, &status);
            const QString marker = QString::fromLatin1(v->marker).toLower();

            QString severity;
            QString verdict;
            if (!marker.isEmpty() && body.contains(marker))
            {
                severity = QStringLiteral("高");
                verdict  = QStringLiteral("未认领，可接管");
            }
            else if (status == 404)
            {
                severity = QStringLiteral("中");
                verdict  = QStringLiteral("页面 404，疑似未认领");
            }
            else if (marker.isEmpty() && (status == 0 || status >= 500))
            {
                // 没有固定未认领文案的厂商（CloudFront / Vercel 等）：只在页面明显不可用时
                // 报低危，正常返回 200 的多半是正经接入，报出来只会变成噪声
                severity = QStringLiteral("低");
                verdict  = QStringLiteral("页面不可用，疑似未认领");
            }
            else
            {
                return;  // 页面正常、也拿不到未认领特征，判为正常使用，不产生噪声
            }

            AssetSummary s;
            s.host     = host;
            s.ip       = ctx.state ? ctx.state->ipOfHost(host) : QString();
            s.category = QStringLiteral("接管风险");
            s.value    = QStringLiteral("%1 → %2").arg(host, QString::fromLatin1(v->vendor));
            s.source   = QStringLiteral("接管检测");
            s.severity = severity;
            s.score    = AssetRank::scoreOf(severity, s.category);
            s.evidence = QStringLiteral("CNAME：%1；HTTP %2；%3")
                             .arg(chain.join(QStringLiteral(" → ")))
                             .arg(status)
                             .arg(verdict);

            if (ctx.state)
                ctx.state->addFinding(s);

            {
                QMutexLocker locker(&mtx);
                if (severity != QStringLiteral("低"))
                    ++risky;
            }

            // 日志放在锁外触发：回调会投递到主线程，持锁调用容易与 UI 线程互等
            if (severity == QStringLiteral("高"))
                ctx.warn(QStringLiteral("%1 疑似可被接管（%2）")
                             .arg(host, QString::fromLatin1(v->vendor)));
        }));
    }
    sync.waitForFinished();

    if (ctx.isCancelled())
    {
        ctx.warn(QStringLiteral("接管检测已被取消"));
        return;
    }

    if (risky > 0)
        ctx.warn(QStringLiteral("接管检测完成：%1 个主机存在接管风险，见「总览」接管风险条目")
                     .arg(risky));
    else
        ctx.ok(QStringLiteral("接管检测完成：未发现可接管的云资源引用"));
}

} // namespace src
