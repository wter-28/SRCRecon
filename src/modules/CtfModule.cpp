#include "modules/CtfModule.h"

#include <QAtomicInt>
#include <QFutureSynchronizer>
#include <QMutex>
#include <QMutexLocker>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>
#include <QtConcurrent>

#include <algorithm>

#include "core/NetUtil.h"

namespace src {

namespace {

/// CTF 常见 flag 格式：flag{...} / ctf{...} / DASCTF{...} 等
const QRegularExpression &flagRegex()
{
    static const QRegularExpression re(
        QStringLiteral("(?i)\\b(flag|ctf|dasctf|nssctf|hgame|moectf|iscc|hctf|suctf|buu|"
                       "rootflag|flagx)\\{[^}\\r\\n]{1,200}\\}"));
    return re;
}

/// 注释中常见的"提示性"关键词，命中则提高强度
bool looksHintful(const QString &text)
{
    static const QStringList kws = {
        QStringLiteral("hint"),     QStringLiteral("flag"),     QStringLiteral("todo"),
        QStringLiteral("fixme"),    QStringLiteral("admin"),    QStringLiteral("password"),
        QStringLiteral("passwd"),   QStringLiteral("secret"),   QStringLiteral("token"),
        QStringLiteral("backup"),   QStringLiteral("debug"),    QStringLiteral("key"),
        QStringLiteral("提示"),     QStringLiteral("密码"),     QStringLiteral("后台"),
        QStringLiteral("管理员"),   QStringLiteral("注释"),     QStringLiteral("答案")
    };
    const QString low = text.toLower();
    for (const QString &k : kws) {
        if (low.contains(k))
            return true;
    }
    return false;
}

/// 清理注释文本：压缩空白并限长，避免刷屏
QString cleanSnippet(const QString &raw, int maxLen = 300)
{
    QString s = raw.simplified();
    if (s.size() > maxLen)
        s = s.left(maxLen) + QStringLiteral("…");
    return s;
}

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

/// CTF 常见敏感路径：路径 / 来源标签 / 预设强度 / 置信度
struct ProbePath {
    QString path;
    QString source;
    QString strength;
    int     confidence;
};

QVector<ProbePath> ctfPaths()
{
    return {
        // flag 直取
        {QStringLiteral("flag"),        QStringLiteral("CTF-flag"),   QStringLiteral("高"), 95},
        {QStringLiteral("flag.txt"),    QStringLiteral("CTF-flag"),   QStringLiteral("高"), 95},
        {QStringLiteral("flag.php"),    QStringLiteral("CTF-flag"),   QStringLiteral("高"), 95},
        {QStringLiteral("f1ag.txt"),    QStringLiteral("CTF-flag"),   QStringLiteral("高"), 90},
        // 源码 / 版本控制泄露
        {QStringLiteral(".git/HEAD"),   QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 95},
        {QStringLiteral(".git/config"), QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral(".svn/entries"),QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 85},
        {QStringLiteral(".DS_Store"),   QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 65},
        // 备份 / 源码包
        {QStringLiteral("www.zip"),     QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("backup.zip"),  QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("source.zip"),  QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("src.zip"),     QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("web.zip"),     QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("wwwroot.zip"), QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 85},
        // 编辑器备份 / 临时文件
        {QStringLiteral("index.php.bak"),   QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 70},
        {QStringLiteral("index.php~"),      QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 65},
        {QStringLiteral("index.php.swp"),   QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 65},
        {QStringLiteral(".index.php.swp"),  QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 65},
        // 配置 / 探测类
        {QStringLiteral(".env"),        QStringLiteral("CTF-敏感文件"), QStringLiteral("高"), 90},
        {QStringLiteral("phpinfo.php"), QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 60},
        {QStringLiteral("info.php"),    QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 60},
        {QStringLiteral("test.php"),    QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 55},
        {QStringLiteral("server-status"), QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 55},
        {QStringLiteral("debug"),       QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 50},
        // 提示 / 入口
        {QStringLiteral("hint.txt"),    QStringLiteral("CTF-提示文件"), QStringLiteral("中"), 65},
        {QStringLiteral("hint.php"),    QStringLiteral("CTF-提示文件"), QStringLiteral("中"), 65},
        {QStringLiteral("tips.txt"),    QStringLiteral("CTF-提示文件"), QStringLiteral("中"), 55},
        {QStringLiteral("robots.txt"),  QStringLiteral("CTF-提示文件"), QStringLiteral("低"), 35},
        {QStringLiteral("sitemap.xml"), QStringLiteral("CTF-提示文件"), QStringLiteral("低"), 30},
        {QStringLiteral("admin/"),      QStringLiteral("CTF-入口"),    QStringLiteral("低"), 30},
        {QStringLiteral("admin.php"),   QStringLiteral("CTF-入口"),    QStringLiteral("低"), 30},
        {QStringLiteral("login.php"),   QStringLiteral("CTF-入口"),    QStringLiteral("低"), 25}
    };
}

/// 对特定敏感文件做内容校验，避免软 404 把任意页面当成命中
bool validateHit(const QString &path, const HttpResponse &res)
{
    if (res.statusCode != 200 || res.body.isEmpty())
        return false;

    const QString low = path.toLower();
    if (low == QStringLiteral(".git/head"))
        return QString::fromUtf8(res.body.left(64)).trimmed().startsWith(QStringLiteral("ref:"));
    if (low == QStringLiteral(".ds_store"))
        return res.body.startsWith(QByteArray("\x00\x00\x00\x01", 4));
    return true;
}

/// 生成响应内容指纹，用于软 404 / 通配基准比对
QByteArray contentFp(const HttpResponse &res)
{
    return QByteArray::number(res.statusCode) + '|'
           + QByteArray::number(res.body.size()) + '|' + res.body.left(128);
}

} // namespace

void CtfModule::run(ModuleContext &ctx)
{
    const EngineOptions &o = *ctx.opt;

    if (o.demo)
    {
        ctx.info(QStringLiteral("演示模式：返回内置 CTF 侦查线索"));
        const QString base = o.baseUrl.isEmpty() ? QStringLiteral("http://example.com") : o.baseUrl;

        UrlRecordList list;
        auto add = [&list](const QString &v, const QString &s, const QString &st, int c) {
            UrlRecord r;
            r.url        = v;
            r.source     = s;
            r.strength   = st;
            r.confidence = c;
            list << r;
        };
        add(QStringLiteral("<!-- hint: 试试 /backup.zip -->"),
            QStringLiteral("CTF-提示注释"), QStringLiteral("中"), 60);
        add(QStringLiteral("flag{ctf_demo_flag}"),
            QStringLiteral("CTF-flag"), QStringLiteral("高"), 95);
        add(joinUrl(base, QStringLiteral(".git/HEAD")),
            QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 95);
        add(QStringLiteral("Server: nginx/1.18.0"),
            QStringLiteral("CTF-响应头"), QStringLiteral("信息"), 15);

        ctx.progress(list.size(), list.size());
        ctx.addUrls(list);
        ctx.ok(QStringLiteral("CTF 初步侦查完成（演示数据）"));
        return;
    }

    QString base = o.baseUrl;
    if (base.isEmpty() && !o.host.isEmpty())
        base = QStringLiteral("http://") + o.host;
    if (base.isEmpty())
    {
        ctx.warn(QStringLiteral("无有效目标，跳过 CTF 初步侦查"));
        return;
    }

    UrlRecordList findings;
    QMutex        mtx;
    QSet<QString> seenKey;

    auto addFinding = [&](const QString &value, const QString &source,
                          const QString &strength, int conf) {
        if (value.trimmed().isEmpty())
            return;
        const QString key = source + QLatin1Char('|') + value;
        QMutexLocker lock(&mtx);
        if (seenKey.contains(key))
            return;
        seenKey.insert(key);

        UrlRecord r;
        r.url        = value;
        r.source     = source;
        r.strength   = strength;
        r.confidence = conf;
        findings.append(r);
    };

    ctx.info(QStringLiteral("CTF 初步侦查：%1").arg(base));

    // ---- 1) 首页内容分析 ----
    const HttpResponse home = NetUtil::httpRequest(base, o.timeoutMs);
    if (home.statusCode > 0)
    {
        const QString html = QString::fromUtf8(home.body);

        // flag 特征
        auto flags = flagRegex().globalMatch(html);
        while (flags.hasNext())
            addFinding(flags.next().captured(0), QStringLiteral("CTF-flag"),
                       QStringLiteral("高"), 95);

        // HTML 注释
        static const QRegularExpression htmlComment(QStringLiteral("<!--([\\s\\S]*?)-->"));
        auto hc = htmlComment.globalMatch(html);
        while (hc.hasNext())
        {
            const QString c = cleanSnippet(hc.next().captured(1));
            if (c.isEmpty())
                continue;
            const bool hint = looksHintful(c);
            addFinding(QStringLiteral("<!-- %1 -->").arg(c),
                       hint ? QStringLiteral("CTF-提示注释") : QStringLiteral("CTF-注释"),
                       hint ? QStringLiteral("中") : QStringLiteral("低"), hint ? 60 : 30);
        }

        // <script> 内的 JS 注释（仅在脚本块中提取，避免把正文里的 // 误当注释）
        static const QRegularExpression scriptBlock(
            QStringLiteral("<script[^>]*>([\\s\\S]*?)</script>"));
        static const QRegularExpression jsLineComment(QStringLiteral("//([^\\r\\n]*)"));
        static const QRegularExpression jsBlockComment(QStringLiteral("/\\*([\\s\\S]*?)\\*/"));
        auto sb = scriptBlock.globalMatch(html);
        while (sb.hasNext())
        {
            const QString js = sb.next().captured(1);
            auto collectJs = [&](const QRegularExpression &re) {
                auto it = re.globalMatch(js);
                while (it.hasNext())
                {
                    const QString c = cleanSnippet(it.next().captured(1));
                    if (c.size() < 4)
                        continue;
                    const bool hint = looksHintful(c);
                    if (!hint && c.size() < 8)
                        continue;  // 过滤极短噪声
                    addFinding(QStringLiteral("/* %1 */").arg(c),
                               hint ? QStringLiteral("CTF-提示注释") : QStringLiteral("CTF-注释"),
                               hint ? QStringLiteral("中") : QStringLiteral("低"),
                               hint ? 55 : 28);
                }
            };
            collectJs(jsLineComment);
            collectJs(jsBlockComment);
        }

        // 隐藏字段
        static const QRegularExpression hiddenInput(
            QStringLiteral("<input[^>]*type\\s*=\\s*[\"']?hidden[\"']?[^>]*>"),
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression valueAttr(
            QStringLiteral("value\\s*=\\s*[\"']([^\"']*)[\"']"),
            QRegularExpression::CaseInsensitiveOption);
        auto hi = hiddenInput.globalMatch(html);
        while (hi.hasNext())
        {
            const QString tag = hi.next().captured(0);
            const auto    vm  = valueAttr.match(tag);
            const QString val = vm.hasMatch() ? cleanSnippet(vm.captured(1), 120) : QString();
            if (val.isEmpty())
                continue;
            const bool isFlag = flagRegex().match(val).hasMatch();
            addFinding(QStringLiteral("hidden: %1").arg(val),
                       isFlag ? QStringLiteral("CTF-flag") : QStringLiteral("CTF-隐藏字段"),
                       isFlag ? QStringLiteral("高") : QStringLiteral("低"), isFlag ? 90 : 30);
        }

        // 目录列表可访问
        if (html.contains(QStringLiteral("Index of /"), Qt::CaseInsensitive))
            addFinding(QStringLiteral("目录列表可访问（Index of /）"),
                       QStringLiteral("CTF-信息"), QStringLiteral("低"), 35);

        // 页面标题
        static const QRegularExpression titleRe(
            QStringLiteral("<title[^>]*>([\\s\\S]*?)</title>"),
            QRegularExpression::CaseInsensitiveOption);
        const auto tm = titleRe.match(html);
        if (tm.hasMatch())
        {
            const QString t = cleanSnippet(tm.captured(1), 120);
            if (!t.isEmpty())
                addFinding(QStringLiteral("标题: %1").arg(t),
                           QStringLiteral("CTF-信息"), QStringLiteral("信息"), 15);
        }

        // 响应头：Server / X-Powered-By / 自定义 X-* / Set-Cookie
        auto headerFinding = [&](const QString &name) {
            const QString v = home.header(name);
            if (v.isEmpty())
                return;
            const bool isFlag = flagRegex().match(v).hasMatch();
            addFinding(QStringLiteral("%1: %2").arg(name, cleanSnippet(v, 160)),
                       isFlag ? QStringLiteral("CTF-flag") : QStringLiteral("CTF-响应头"),
                       isFlag ? QStringLiteral("高") : QStringLiteral("信息"), isFlag ? 90 : 15);
        };
        headerFinding(QStringLiteral("server"));
        headerFinding(QStringLiteral("x-powered-by"));

        for (auto it = home.headers.constBegin(); it != home.headers.constEnd(); ++it)
        {
            if (it.key().startsWith(QStringLiteral("x-"))
                && it.key() != QStringLiteral("x-powered-by"))
                addFinding(QStringLiteral("%1: %2").arg(it.key(), cleanSnippet(it.value(), 160)),
                           QStringLiteral("CTF-响应头"), QStringLiteral("低"), 25);
        }

        const QString cookie = home.header(QStringLiteral("set-cookie"));
        if (!cookie.isEmpty() && flagRegex().match(cookie).hasMatch())
            addFinding(QStringLiteral("Set-Cookie: %1").arg(cleanSnippet(cookie, 160)),
                       QStringLiteral("CTF-flag"), QStringLiteral("高"), 90);
    }
    else
    {
        ctx.warn(QStringLiteral("首页无响应：%1").arg(
            home.errorString.isEmpty() ? QStringLiteral("连接失败") : home.errorString));
    }

    ctx.progress(1, 2);
    if (ctx.isCancelled())
        return;

    // ---- 2) CTF 常见敏感路径探测 ----
    const QVector<ProbePath> paths = ctfPaths();
    ctx.info(QStringLiteral("探测 %1 个 CTF 常见敏感路径").arg(paths.size()));

    // 软 404 基准：随机路径若返回 200，记录其指纹用于比对
    QByteArray wildcardFp;
    {
        const QString    rndPath = QStringLiteral("ctf-recon-%1.html")
                                      .arg(QRandomGenerator::global()->generate(), 8, 16,
                                           QLatin1Char('0'));
        const HttpResponse probe = NetUtil::httpRequest(joinUrl(base, rndPath), o.timeoutMs);
        if (probe.statusCode == 200)
            wildcardFp = contentFp(probe);
    }

    QAtomicInt done{0};
    const int  total = paths.size();
    QFutureSynchronizer<void> sync;
    for (const ProbePath &p : paths)
    {
        sync.addFuture(QtConcurrent::run(ctx.pool, [&, base, p, wildcardFp]() {
            if (ctx.isCancelled())
                return;

            const QString    url = joinUrl(base, p.path);
            const HttpResponse res = NetUtil::httpRequest(url, o.timeoutMs);

            if (res.statusCode == 200 && !res.body.isEmpty())
            {
                const bool soft404 = !wildcardFp.isEmpty() && contentFp(res) == wildcardFp;
                if (!soft404 && validateHit(p.path, res))
                {
                    const bool isFlag =
                        flagRegex().match(QString::fromUtf8(res.body.left(4096))).hasMatch();
                    addFinding(url,
                               isFlag ? QStringLiteral("CTF-flag") : p.source,
                               isFlag ? QStringLiteral("高") : p.strength,
                               isFlag ? 95 : p.confidence);
                }
            }

            const int d = done.fetchAndAddRelaxed(1) + 1;
            if (d % 8 == 0 || d == total)
                ctx.progress(1 + d * 1 / qMax(1, total), 2);
        }));
    }
    sync.waitForFinished();

    if (ctx.isCancelled())
    {
        ctx.warn(QStringLiteral("CTF 初步侦查已被取消"));
        return;
    }

    // 排序：强度降序 → 来源 → 内容
    auto levelOf = [](const QString &s) {
        if (s == QStringLiteral("高")) return 3;
        if (s == QStringLiteral("中")) return 2;
        if (s == QStringLiteral("低")) return 1;
        return 0;
    };
    std::sort(findings.begin(), findings.end(),
              [&](const UrlRecord &a, const UrlRecord &b) {
                  const int la = levelOf(a.strength);
                  const int lb = levelOf(b.strength);
                  if (la != lb)
                      return la > lb;
                  if (a.source != b.source)
                      return a.source < b.source;
                  return a.url < b.url;
              });

    ctx.progress(2, 2);
    ctx.addUrls(findings);
    ctx.ok(QStringLiteral("CTF 初步侦查完成，发现 %1 条线索").arg(findings.size()));
}

} // namespace src
