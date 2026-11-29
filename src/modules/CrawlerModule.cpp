#include "modules/CrawlerModule.h"

#include <QFutureSynchronizer>
#include <QMutex>
#include <QMutexLocker>
#include <QRegularExpression>
#include <QSet>
#include <QThreadPool>
#include <QUrl>
#include <QtConcurrent/QtConcurrentRun>

#include <algorithm>
#include <atomic>

#include "core/DemoData.h"
#include "core/JsExtract.h"
#include "core/NetUtil.h"
#include "core/NoiseFilter.h"

namespace src {

namespace {

/// 判断是否为可继续抓取解析的页面类型
bool isCrawlable(const QString &contentType)
{
    const QString ct = contentType.toLower();
    return ct.isEmpty() || ct.contains(QStringLiteral("html")) || ct.contains(QStringLiteral("xml"))
           || ct.contains(QStringLiteral("json")) || ct.contains(QStringLiteral("javascript"))
           || ct.contains(QStringLiteral("text/plain"));
}

/// 从 HTML/JS 文本中提取候选链接
QStringList extractLinks(const QByteArray &body)
{
    static const QRegularExpression attrRe(
        QStringLiteral("(?:href|src|action|data-url|url)\\s*=\\s*[\"']([^\"'#\\s]+)[\"']"),
        QRegularExpression::CaseInsensitiveOption);

    static const QRegularExpression quotedRe(
        QStringLiteral("[\"']((?:https?:)?//[a-z0-9\\-._]+[^\"'\\s<>]*)[\"']"),
        QRegularExpression::CaseInsensitiveOption);

    const QString text = QString::fromUtf8(body.left(500 * 1024));

    QStringList links;
    auto collect = [&links, &text](const QRegularExpression &re) {
        auto it = re.globalMatch(text);
        while (it.hasNext()) {
            const QRegularExpressionMatch m = it.next();
            const QString v = m.captured(1).trimmed();
            if (!v.isEmpty())
                links << v;
        }
    };
    collect(attrRe);
    collect(quotedRe);
    links.removeDuplicates();
    return links;
}

/// 规范化 URL：过滤无效协议与静态资源中的非页面类型
QString normalizeUrl(const QString &baseUrl, const QString &raw)
{
    if (raw.isEmpty())
        return QString();

    const QString low = raw.toLower();
    if (low.startsWith(QStringLiteral("javascript:"))
        || low.startsWith(QStringLiteral("mailto:"))
        || low.startsWith(QStringLiteral("tel:"))
        || low.startsWith(QStringLiteral("data:"))
        || low.startsWith(QStringLiteral("about:"))
        || low.startsWith(QStringLiteral("#")))
        return QString();

    QUrl url = QUrl(baseUrl).resolved(QUrl(raw));
    if (!url.isValid() || url.scheme().isEmpty())
        return QString();
    if (url.scheme() != QLatin1String("http") && url.scheme() != QLatin1String("https"))
        return QString();

    url.setFragment(QString());
    return url.toString();
}

/// 依据扩展名判断资源来源类型
QString sourceOf(const QString &url)
{
    const QString path = QUrl(url).path().toLower();
    if (path.endsWith(QStringLiteral(".js")))  return QStringLiteral("JS文件");
    if (path.endsWith(QStringLiteral(".css"))) return QStringLiteral("样式文件");
    if (path.endsWith(QStringLiteral(".json")))return QStringLiteral("数据文件");
    if (path.endsWith(QStringLiteral(".pdf"))) return QStringLiteral("文档");
    return QStringLiteral("爬虫页面");
}

} // namespace

void CrawlerModule::run(ModuleContext &ctx)
{
    const EngineOptions &o = *ctx.opt;

    if (o.demo) {
        ctx.info(QStringLiteral("演示模式：返回内置链接数据"));
        const UrlRecordList list =
            demo::urls(o.baseUrl.isEmpty() ? QStringLiteral("http://example.com") : o.baseUrl);
        ctx.progress(list.size(), list.size());
        ctx.addUrls(list);
        ctx.ok(QStringLiteral("收集到 %1 条链接（演示数据）").arg(list.size()));
        return;
    }

    // 串联：从所有存活的 Web 服务起爬，并补充根目标
    QStringList starts;
    if (ctx.state)
        starts = ctx.state->aliveWeb();
    QString fallback = o.baseUrl;
    if (fallback.isEmpty() && !o.host.isEmpty())
        fallback = QStringLiteral("http://") + o.host;
    if (!fallback.isEmpty() && !starts.contains(fallback))
        starts.prepend(fallback);
    starts.removeDuplicates();

    const int cap = qMax(1, o.maxWebTargets);
    if (starts.size() > cap)
    {
        ctx.warn(QStringLiteral("爬虫起始目标 %1 个，超出上限 %2，仅使用前 %2 个")
                     .arg(starts.size()).arg(cap));
        starts = starts.mid(0, cap);
    }
    if (starts.isEmpty())
    {
        ctx.error(QStringLiteral("目标为空，跳过爬虫"));
        return;
    }

    const int maxPages = qMax(1, o.crawlMaxPages);
    const int maxDepth = qMax(0, o.crawlDepth);

    // 允许同源的起始主机集合（多站点串联时均视为站内）
    QSet<QString> allowedHosts;
    for (const QString &s : starts)
    {
        const QString h = QUrl(s).host().toLower();
        if (!h.isEmpty())
            allowedHosts.insert(h);
    }

    ctx.info(QStringLiteral("起始地址 %1 个，最大页面数：%2，最大深度：%3，跟随站外：%4")
                 .arg(starts.size())
                 .arg(maxPages)
                 .arg(maxDepth)
                 .arg(o.crawlExternal ? QStringLiteral("是") : QStringLiteral("否")));

    struct Item { QString url; int depth; };

    QVector<Item> current;
    QSet<QString> visited;
    for (const QString &s : starts)
    {
        current << Item{s, 0};
        visited.insert(s);
    }

    QMutex mtx;
    UrlRecordList records;
    QSet<QString> extraKeys;  // 接口 / 敏感信息去重键
    std::atomic<int> fetched{0};
    std::atomic<int> noiseFiltered{0};  // 智能降噪：被过滤的噪声条目数

    while (!current.isEmpty() && !ctx.isCancelled()) {
        // 达到上限则截断本层任务
        QVector<Item> wave = current;
        if (wave.size() > maxPages - fetched.load())
            wave = wave.mid(0, qMax(0, maxPages - fetched.load()));
        if (wave.isEmpty())
            break;

        QVector<Item> next;

        QFutureSynchronizer<void> sync;
        for (const Item &item : wave) {
            sync.addFuture(QtConcurrent::run(ctx.pool, [&, item]() {
                if (ctx.isCancelled())
                    return;

                // 智能降噪：噪声 URL 不做记录与提取
                if (o.noiseFilter && noise::isNoiseUrl(item.url))
                {
                    ++noiseFiltered;
                    return;
                }

                const HttpResponse res = NetUtil::httpRequest(item.url, o.timeoutMs);

                UrlRecord rec;
                rec.url         = item.url;
                rec.statusCode  = res.statusCode;
                rec.contentType = res.contentType().section(QLatin1Char(';'), 0, 0);
                rec.length      = res.contentLength();
                rec.source      = sourceOf(item.url);

                {
                    QMutexLocker locker(&mtx);
                    records.append(rec);
                }

                const int d = ++fetched;
                ctx.progress(qMin(d, maxPages), maxPages);

                // 仅对可解析的内容做提取（JS / HTML / JSON 等）
                if (!res.ok || !isCrawlable(rec.contentType))
                    return;

                // JS 扫描：接口路径 / 参数名 / 密钥凭据 / SourceMap / 信息泄露，
                // 不受爬取深度限制，保证深层 JS 资产同样被扫描
                QVector<UrlRecord> extra;
                // 普通字符串列表按「信息」级别入库（如接口参数名）
                auto pushExtra = [&extra](const QStringList &items, const QString &source) {
                    for (const QString &v : items)
                    {
                        UrlRecord r;
                        r.url       = v;
                        r.source    = source;
                        r.strength  = QStringLiteral("信息");
                        r.confidence = jsx::confidenceOf(r.strength);
                        extra << r;
                    }
                };
                // 分级发现：携带强度与置信度
                auto pushFindings = [&extra](const QVector<jsx::Finding> &items,
                                             const QString &source) {
                    for (const jsx::Finding &f : items)
                    {
                        UrlRecord r;
                        r.url        = f.text;
                        r.source     = source;
                        r.strength   = f.strength;
                        r.confidence = f.confidence;
                        extra << r;
                    }
                };

                for (const jsx::Finding &f : jsx::extractEndpointsGraded(res.body, item.url))
                {
                    UrlRecord r;
                    r.url        = f.text;
                    r.source     = QStringLiteral("JS接口");
                    r.strength   = f.strength;
                    r.confidence = f.confidence;
                    extra << r;
                    // 同步登记为接口候选，供后续暴露面模块串联探测
                    if (ctx.state)
                        ctx.state->addEndpointCandidate(f.text);
                }
                pushExtra(jsx::extractParamNames(res.body), QStringLiteral("接口参数"));
                pushFindings(jsx::extractSecretsGraded(res.body), QStringLiteral("敏感信息"));
                pushFindings(jsx::extractSourceMapsGraded(res.body, item.url), QStringLiteral("SourceMap"));
                pushFindings(jsx::extractInfoLeaksGraded(res.body, item.url), QStringLiteral("信息泄露"));

                {
                    QMutexLocker locker(&mtx);
                    for (const UrlRecord &r : extra)
                    {
                        const QString k = r.source + QLatin1Char('|') + r.url;
                        if (extraKeys.contains(k))
                            continue;
                        // 智能降噪：敏感信息 / 信息泄露按值判定，其余按 URL 判定
                        if (o.noiseFilter)
                        {
                            const bool isValue = r.source == QStringLiteral("敏感信息")
                                                 || r.source == QStringLiteral("信息泄露");
                            if (isValue ? noise::isNoiseValue(r.url) : noise::isNoiseUrl(r.url))
                            {
                                ++noiseFiltered;
                                continue;
                            }
                        }
                        // 最低强度过滤：低于阈值的线索不入库（"收集比较水"的核心开关）
                        if (o.minStrength > 0
                            && jsx::strengthLevel(r.strength) < o.minStrength)
                        {
                            ++noiseFiltered;
                            continue;
                        }
                        extraKeys.insert(k);
                        records << r;
                    }
                }

                // 仅在还有深度余量时继续扩展站内链接
                if (item.depth >= maxDepth)
                    return;

                const QStringList rawLinks = extractLinks(res.body);
                QVector<Item> local;
                for (const QString &raw : rawLinks) {
                    const QString abs = normalizeUrl(item.url, raw);
                    if (abs.isEmpty())
                        continue;

                    // 智能降噪：跳过噪声链接，不再抓取第三方统计 / 图片等
                    if (o.noiseFilter && noise::isNoiseUrl(abs))
                    {
                        ++noiseFiltered;
                        continue;
                    }

                    const bool sameHost = allowedHosts.contains(QUrl(abs).host().toLower());
                    if (!sameHost && !o.crawlExternal)
                        continue;

                    {
                        QMutexLocker locker(&mtx);
                        if (visited.contains(abs))
                            continue;
                        visited.insert(abs);
                    }

                    local << Item{abs, item.depth + 1};
                }

                if (!local.isEmpty()) {
                    QMutexLocker locker(&mtx);
                    next += local;
                }
            }));
        }
        sync.waitForFinished();

        current = next;
    }

    if (ctx.isCancelled())
        ctx.warn(QStringLiteral("爬虫已被取消"));

    // 站外链接单独补充记录
    for (const QString &u : visited) {
        if (!allowedHosts.contains(QUrl(u).host().toLower())) {
            UrlRecord r;
            r.url = u;
            r.source = QStringLiteral("站外链接");
            records << r;
        }
    }

    std::sort(records.begin(), records.end(),
              [](const UrlRecord &a, const UrlRecord &b) { return a.url < b.url; });

    ctx.addUrls(records);
    if (o.noiseFilter && noiseFiltered.load() > 0)
        ctx.info(QStringLiteral("智能降噪：已过滤 %1 条噪声条目").arg(noiseFiltered.load()));
    ctx.ok(QStringLiteral("爬取完成，共记录 %1 条 URL / 接口 / 参数 / 密钥 / SourceMap / 信息泄露")
               .arg(records.size()));
}

} // namespace src
