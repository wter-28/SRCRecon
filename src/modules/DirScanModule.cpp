#include "modules/DirScanModule.h"

#include <QFutureSynchronizer>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QRandomGenerator>
#include <QSet>
#include <QThreadPool>
#include <QUrl>
#include <QtConcurrent/QtConcurrentRun>

#include <algorithm>
#include <atomic>

#include "core/AssetRank.h"
#include "core/DemoData.h"
#include "core/NetUtil.h"
#include "core/Wordlists.h"

namespace src {

namespace {

QString joinUrl(const QString &base, const QString &path)
{
    QString b = base;
    while (b.endsWith(QLatin1Char('/')))
        b.chop(1);
    QString p = path;
    while (p.startsWith(QLatin1Char('/')))
        p = p.mid(1);
    return b + QLatin1Char('/') + p;
}

/// 生成响应内容的轻量指纹：状态码 + 内容长度 + 正文前 256 字节。
/// 用于软 404 / 通配响应检测：任意路径都返回同一份页面时，指纹会高度一致。
QByteArray contentFingerprint(const HttpResponse &res)
{
    QByteArray fp;
    fp.reserve(272);
    fp.append(QByteArray::number(res.statusCode));
    fp.append('|');
    fp.append(QByteArray::number(res.body.size()));
    fp.append('|');
    fp.append(res.body.left(256));
    return fp;
}

/// 依据路径关键字与状态码给出提示
QString riskNote(const QString &path, int code)
{
    if (code == 403) return QStringLiteral("禁止访问（可能存在）");
    if (code == 401) return QStringLiteral("需认证");
    if (code == 302 || code == 301) return QStringLiteral("跳转");

    const QString p = path.toLower();
    if (code == 200) {
        if (p.contains(QStringLiteral(".git")) || p.contains(QStringLiteral(".svn")))
            return QStringLiteral("源码泄露");
        if (p.contains(QStringLiteral(".env")) || p.contains(QStringLiteral("config")))
            return QStringLiteral("配置泄露");
        if (p.contains(QStringLiteral("backup")) || p.contains(QStringLiteral(".zip"))
            || p.contains(QStringLiteral(".sql")) || p.contains(QStringLiteral(".bak")))
            return QStringLiteral("备份泄露");
        if (p.contains(QStringLiteral("actuator")) || p.contains(QStringLiteral("swagger"))
            || p.contains(QStringLiteral("api-docs")) || p.contains(QStringLiteral("druid")))
            return QStringLiteral("敏感接口");
        if (p.contains(QStringLiteral("phpinfo")) || p.contains(QStringLiteral("server-status")))
            return QStringLiteral("信息泄露");
        if (p.contains(QStringLiteral("admin")) || p.contains(QStringLiteral("manage"))
            || p.contains(QStringLiteral("console")))
            return QStringLiteral("管理入口");
        if (p.contains(QStringLiteral("upload")) || p.contains(QStringLiteral("download")))
            return QStringLiteral("文件目录");
        return QStringLiteral("成功");
    }
    if (code >= 500) return QStringLiteral("服务器错误");
    return statusNote(code);
}

} // namespace

void DirScanModule::run(ModuleContext &ctx)
{
    const EngineOptions &o = *ctx.opt;

    if (o.demo) {
        ctx.info(QStringLiteral("演示模式：返回内置目录探测数据"));
        const DirRecordList list =
            demo::dirs(o.baseUrl.isEmpty() ? QStringLiteral("http://example.com") : o.baseUrl);
        ctx.progress(list.size(), list.size());
        ctx.addDirs(list);
        ctx.ok(QStringLiteral("发现 %1 个有效路径（演示数据）").arg(list.size()));
        return;
    }

    // 串联：对每个存活的 Web 服务分别做目录 / 敏感路径探测
    QStringList targets;
    if (ctx.state)
        targets = ctx.state->aliveWeb();
    QString fallback = o.baseUrl;
    if (fallback.isEmpty() && !o.host.isEmpty())
        fallback = QStringLiteral("http://") + o.host;
    if (!fallback.isEmpty() && !targets.contains(fallback))
        targets.prepend(fallback);
    targets.removeDuplicates();

    const int cap = qMax(1, o.maxWebTargets);
    if (targets.size() > cap)
    {
        ctx.warn(QStringLiteral("目录探测目标 %1 个，超出上限 %2，仅探测前 %2 个")
                     .arg(targets.size()).arg(cap));
        targets = targets.mid(0, cap);
    }
    if (targets.isEmpty())
    {
        ctx.error(QStringLiteral("目标为空，跳过目录探测"));
        return;
    }

    const QStringList dict = words::loadWordlist(o.dirWordlist, words::directories());
    ctx.info(QStringLiteral("目录字典条目：%1，探测目标 %2 个").arg(dict.size()).arg(targets.size()));

    std::atomic<int> done{0};
    QMutex mtx;
    QSet<QString> seen;  // 跨目标按 url 去重，避免同一路径在多目标下重复命中
    DirRecordList hits;

    // 通配符 / 软 404 基准：先逐目标探一次随机路径。
    // 基准表必须在并发开始前建好：QHash 不支持多线程边写边读。
    QHash<QString, QByteArray> baseFp;
    for (const QString &base : targets)
    {
        const QString rndPath = QStringLiteral("src-recon-%1.html")
                                    .arg(QRandomGenerator::global()->generate(), 8, 16, QLatin1Char('0'));
        const HttpResponse probe = NetUtil::httpRequest(joinUrl(base, rndPath), o.timeoutMs);
        if (probe.statusCode == 200)
        {
            baseFp.insert(base, contentFingerprint(probe));
            ctx.warn(QStringLiteral("%1 检测到通配响应，结果可能存在误报").arg(base));
        }
    }

    const int total = targets.size() * dict.size();
    QFutureSynchronizer<void> sync;
    for (const QString &base : targets)
    {
        const bool wildcard = baseFp.contains(base);
        const QByteArray wildcardFp = baseFp.value(base);

        for (const QString &path : dict)
        {
            sync.addFuture(QtConcurrent::run(ctx.pool, [&, base, path, wildcard, wildcardFp]() {
                if (ctx.isCancelled())
                    return;

                const QString url = joinUrl(base, path);
                const HttpResponse res = NetUtil::httpRequest(url, o.timeoutMs);

                const bool interesting = res.statusCode > 0 && res.statusCode != 404
                                         && res.statusCode != 400;
                if (interesting) {
                    // 软 404 / 通配过滤：响应与随机路径指纹完全一致时，
                    // 说明站点对任意路径都返回同一页面，不是真实发现
                    if (!wildcardFp.isEmpty()
                        && contentFingerprint(res) == wildcardFp)
                        return;

                    DirRecord r;
                    r.url          = url;
                    r.statusCode   = res.statusCode;
                    r.length       = res.contentLength();
                    r.contentType  = res.contentType().section(QLatin1Char(';'), 0, 0);
                    r.note         = riskNote(path, res.statusCode);
                    if (wildcard && res.statusCode == 200)
                        r.note += QStringLiteral("（疑似通配）");
                    r.severity     = AssetRank::severityOf(r);

                    QMutexLocker locker(&mtx);
                    if (!seen.contains(r.url)) {
                        seen.insert(r.url);
                        hits.append(r);
                    }
                }

                const int d = ++done;
                if (d % 40 == 0 || d == total)
                    ctx.progress(d, total);
            }));
        }
    }
    sync.waitForFinished();

    if (ctx.isCancelled()) {
        ctx.warn(QStringLiteral("目录探测已被取消"));
        return;
    }

    // ---- 二次探测：由已命中路径推导衍生面 ----
    // 1) 备份 / 编辑器残留副本：a.php.bak、a.js~、a.php.swp 往往绕过 403 直接给出源码
    // 2) 目录下一层：命中的目录再探一层，后台 / 上传 / 备份目录常藏在这一层
    struct Cand
    {
        QString url;
        QString base;
        QString note;
        bool    isDir = false;
    };
    QVector<Cand> cands;
    {
        const QStringList subs = words::subDirectories();
        int backupHits = 0;
        int dirHits    = 0;
        const int kMaxBackup = 40;   // 参与衍生的文件命中数
        const int kMaxDir    = 12;   // 参与递归的目录命中数

        for (const DirRecord &r : hits)
        {
            if (r.statusCode != 200 && r.statusCode != 403)
                continue;

            const QUrl u(r.url);
            const QString path = u.path();
            QString base = u.scheme() + QStringLiteral("://") + u.host();
            if (u.port() > 0)
                base += QStringLiteral(":%1").arg(u.port());

            const QString lastSeg = path.section(QLatin1Char('/'), -1);
            const bool looksDir = path.endsWith(QLatin1Char('/'))
                                  || (r.statusCode == 200 && !lastSeg.contains(QLatin1Char('.'))
                                      && r.contentType.contains(QStringLiteral("html")));

            if (looksDir && dirHits < kMaxDir)
            {
                ++dirHits;
                for (const QString &sub : subs)
                {
                    Cand c;
                    c.url   = joinUrl(r.url, sub);
                    c.base  = base;
                    c.isDir = true;
                    c.note  = riskNote(sub, 200);
                    cands << c;
                }
                continue;
            }

            if (backupHits < kMaxBackup)
            {
                const QStringList variants = words::backupVariants(r.url);
                if (variants.isEmpty())
                    continue;
                ++backupHits;
                for (const QString &v : variants)
                {
                    Cand c;
                    c.url  = v;
                    c.base = base;
                    c.note = QStringLiteral("备份/源码副本");
                    cands << c;
                }
            }
        }
    }

    // 请求总量兜底：衍生面再诱人也不能让单次扫描无限膨胀
    constexpr int kMaxDerived = 480;
    if (cands.size() > kMaxDerived)
        cands = cands.mid(0, kMaxDerived);

    if (!cands.isEmpty())
    {
        ctx.info(QStringLiteral("衍生探测：备份副本 / 目录下一层，共 %1 个候选").arg(cands.size()));

        std::atomic<int> done2{0};
        const int total2 = cands.size();
        QFutureSynchronizer<void> sync2;
        for (const Cand &c : cands)
        {
            sync2.addFuture(QtConcurrent::run(ctx.pool, [&, c]() {
                if (ctx.isCancelled())
                    return;

                const HttpResponse res = NetUtil::httpRequest(c.url, o.timeoutMs);
                const int d = ++done2;
                if (d % 40 == 0 || d == total2)
                    ctx.progress(d, total2);

                if (res.statusCode <= 0 || res.statusCode == 404 || res.statusCode == 400)
                    return;

                // 软 404：与目标基准指纹一致的不是真实发现
                const QByteArray fp = baseFp.value(c.base);
                if (!fp.isEmpty() && contentFingerprint(res) == fp)
                    return;

                // 备份副本只认非 HTML 内容：返回首页说明是伪静态兜底，不是文件本体
                if (!c.isDir && res.statusCode == 200 && res.isHtml()
                    && res.body.left(256).toLower().contains("<html"))
                    return;

                DirRecord r;
                r.url         = c.url;
                r.statusCode  = res.statusCode;
                r.length      = res.contentLength();
                r.contentType = res.contentType().section(QLatin1Char(';'), 0, 0);
                r.note        = c.isDir ? riskNote(QUrl(c.url).path(), res.statusCode) : c.note;
                r.severity    = AssetRank::severityOf(r);

                QMutexLocker locker(&mtx);
                if (!seen.contains(r.url)) {
                    seen.insert(r.url);
                    hits.append(r);
                }
            }));
        }
        sync2.waitForFinished();
    }

    std::sort(hits.begin(), hits.end(), [](const DirRecord &a, const DirRecord &b) {
        if (a.statusCode != b.statusCode)
            return a.statusCode < b.statusCode;
        return a.url < b.url;
    });

    ctx.addDirs(hits);
    ctx.ok(QStringLiteral("目录探测完成，命中 %1 个路径").arg(hits.size()));
}

} // namespace src
