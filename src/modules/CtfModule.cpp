#include "modules/CtfModule.h"

#include <QAtomicInt>
#include <QFutureSynchronizer>
#include <QMutex>
#include <QMutexLocker>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>
#include <QUrl>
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
                       "rootflag|flagx|ctfshow|geek|whale|n1ctf|xctf)\\{(?:[^}\\r\\n]{0,200})\\}"));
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
        QStringLiteral("shell"),    QStringLiteral("upload"),   QStringLiteral("include"),
        QStringLiteral("source"),   QStringLiteral("config"),   QStringLiteral("api"),
        QStringLiteral("提示"),     QStringLiteral("密码"),     QStringLiteral("后台"),
        QStringLiteral("管理员"),   QStringLiteral("注释"),     QStringLiteral("答案"),
        QStringLiteral("源码"),     QStringLiteral("备份"),     QStringLiteral("测试")
    };
    const QString low = text.toLower();
    for (const QString &k : kws)
    {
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
    const QVector<ProbePath> raw = {
        // ---- flag 直取 ----
        {QStringLiteral("flag"),            QStringLiteral("CTF-flag"),   QStringLiteral("高"), 95},
        {QStringLiteral("flag.txt"),        QStringLiteral("CTF-flag"),   QStringLiteral("高"), 95},
        {QStringLiteral("flag.php"),        QStringLiteral("CTF-flag"),   QStringLiteral("高"), 95},
        {QStringLiteral("f1ag.txt"),        QStringLiteral("CTF-flag"),   QStringLiteral("高"), 90},
        {QStringLiteral("flag_is_here.txt"),QStringLiteral("CTF-flag"),   QStringLiteral("高"), 88},

        // ---- 版本控制泄露（除 HEAD 外都补内容校验）----
        {QStringLiteral(".git/HEAD"),           QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 95},
        {QStringLiteral(".git/config"),         QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral(".git/index"),          QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 88},
        {QStringLiteral(".git/logs/HEAD"),      QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 88},
        {QStringLiteral(".git/COMMIT_EDITMSG"), QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 70},
        {QStringLiteral(".git/refs/heads/master"), QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 70},
        {QStringLiteral(".svn/entries"),        QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 70},
        {QStringLiteral(".svn/wc.db"),          QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 88},
        {QStringLiteral(".hg/requires"),        QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 65},
        {QStringLiteral("CVS/Entries"),         QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 60},
        {QStringLiteral("WEB-INF/web.xml"),     QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 85},
        {QStringLiteral("META-INF/MANIFEST.MF"),QStringLiteral("CTF-源码泄露"), QStringLiteral("低"), 45},

        // ---- 备份 / 源码包（靠魔数校验）----
        {QStringLiteral("www.zip"),         QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("backup.zip"),      QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("source.zip"),      QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("src.zip"),         QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("web.zip"),         QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90},
        {QStringLiteral("html.zip"),        QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 88},
        {QStringLiteral("wwwroot.zip"),     QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 85},
        {QStringLiteral("www.tar.gz"),      QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 88},
        {QStringLiteral("backup.tar.gz"),   QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 88},
        {QStringLiteral("web.tar.gz"),      QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 88},
        {QStringLiteral("1.zip"),           QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 60},
        {QStringLiteral("db.sql"),          QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 85},
        {QStringLiteral("database.sql"),    QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 85},
        {QStringLiteral("backup.sql"),      QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 85},
        {QStringLiteral("dump.sql"),        QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 70},

        // ---- 编辑器备份 / 临时文件 ----
        {QStringLiteral("index.php.bak"),   QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 70},
        {QStringLiteral("index.php~"),      QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 65},
        {QStringLiteral("index.php.swp"),   QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 65},
        {QStringLiteral(".index.php.swp"),  QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 65},
        {QStringLiteral("index.php.old"),   QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 65},
        {QStringLiteral("index.php.save"),  QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 60},
        {QStringLiteral("index.php.txt"),   QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 60},
        {QStringLiteral("index.bak"),       QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 60},
        {QStringLiteral("www.bak"),         QStringLiteral("CTF-源码泄露"), QStringLiteral("中"), 55},
        {QStringLiteral(".DS_Store"),       QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 65},

        // ---- 配置 / 敏感文件 ----
        {QStringLiteral(".env"),            QStringLiteral("CTF-敏感文件"), QStringLiteral("高"), 90},
        {QStringLiteral(".env.bak"),        QStringLiteral("CTF-敏感文件"), QStringLiteral("高"), 85},
        {QStringLiteral(".env.local"),      QStringLiteral("CTF-敏感文件"), QStringLiteral("高"), 85},
        {QStringLiteral("config.php"),      QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 60},
        {QStringLiteral("config.php.bak"),  QStringLiteral("CTF-敏感文件"), QStringLiteral("高"), 80},
        {QStringLiteral(".htaccess"),       QStringLiteral("CTF-敏感文件"), QStringLiteral("低"), 40},
        {QStringLiteral(".bash_history"),   QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 65},
        {QStringLiteral("composer.json"),   QStringLiteral("CTF-信息"),     QStringLiteral("低"), 40},
        {QStringLiteral("package.json"),    QStringLiteral("CTF-信息"),     QStringLiteral("低"), 35},
        {QStringLiteral("Dockerfile"),      QStringLiteral("CTF-信息"),     QStringLiteral("低"), 40},
        {QStringLiteral("phpinfo.php"),     QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 60},
        {QStringLiteral("info.php"),        QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 60},
        {QStringLiteral("test.php"),        QStringLiteral("CTF-敏感文件"), QStringLiteral("低"), 45},
        {QStringLiteral("server-status"),   QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 55},
        {QStringLiteral("debug"),           QStringLiteral("CTF-敏感文件"), QStringLiteral("中"), 50},
        {QStringLiteral("console"),         QStringLiteral("CTF-入口"),     QStringLiteral("低"), 35},

        // ---- 提示 / 入口 ----
        {QStringLiteral("hint.txt"),        QStringLiteral("CTF-提示文件"), QStringLiteral("中"), 65},
        {QStringLiteral("hint.php"),        QStringLiteral("CTF-提示文件"), QStringLiteral("中"), 65},
        {QStringLiteral("tips.txt"),        QStringLiteral("CTF-提示文件"), QStringLiteral("低"), 50},
        {QStringLiteral("notice.txt"),      QStringLiteral("CTF-提示文件"), QStringLiteral("低"), 45},
        {QStringLiteral("readme.txt"),      QStringLiteral("CTF-提示文件"), QStringLiteral("低"), 40},
        {QStringLiteral("robots.txt"),      QStringLiteral("CTF-提示文件"), QStringLiteral("低"), 30},
        {QStringLiteral("sitemap.xml"),     QStringLiteral("CTF-提示文件"), QStringLiteral("低"), 25},
        {QStringLiteral("admin/"),          QStringLiteral("CTF-入口"),     QStringLiteral("低"), 30},
        {QStringLiteral("admin.php"),       QStringLiteral("CTF-入口"),     QStringLiteral("低"), 30},
        {QStringLiteral("login.php"),       QStringLiteral("CTF-入口"),     QStringLiteral("低"), 25},

        // ---- 常见框架 / 接口特征（CTF 常考的漏洞方向提示）----
        {QStringLiteral("api/"),            QStringLiteral("CTF-入口"),     QStringLiteral("低"), 30},
        {QStringLiteral("api.php"),         QStringLiteral("CTF-入口"),     QStringLiteral("低"), 30},
        {QStringLiteral("upload/"),         QStringLiteral("CTF-入口"),     QStringLiteral("低"), 30},
        {QStringLiteral("uploads/"),        QStringLiteral("CTF-入口"),     QStringLiteral("低"), 30},
        {QStringLiteral("backup/"),         QStringLiteral("CTF-入口"),     QStringLiteral("低"), 30},
        {QStringLiteral("data/"),           QStringLiteral("CTF-入口"),     QStringLiteral("低"), 25},
        {QStringLiteral("tmp/"),            QStringLiteral("CTF-入口"),     QStringLiteral("低"), 25},
        {QStringLiteral("include/"),        QStringLiteral("CTF-入口"),     QStringLiteral("低"), 25},
        {QStringLiteral("conf/"),           QStringLiteral("CTF-入口"),     QStringLiteral("低"), 25},
        {QStringLiteral("config/"),         QStringLiteral("CTF-入口"),     QStringLiteral("低"), 25}
    };

    // 去重：路径重复只会白费请求
    QVector<ProbePath> out;
    QSet<QString> seen;
    out.reserve(raw.size());
    for (const ProbePath &p : raw)
    {
        const QString k = p.path.toLower();
        if (seen.contains(k))
            continue;
        seen.insert(k);
        out << p;
    }
    return out;
}

/// 对特定敏感文件做内容校验，避免软 404 把任意页面当成命中。
/// 这是本模块防误报的核心：不同文件类型用各自的特征做真伪判定。
bool validateHit(const QString &path, const HttpResponse &res)
{
    if (res.statusCode != 200 || res.body.isEmpty())
        return false;

    const QString    low  = path.toLower();
    const QByteArray head = res.body.left(512);
    const QString    text = QString::fromUtf8(head);
    const bool isHtmlPage = text.contains(QStringLiteral("<html"), Qt::CaseInsensitive)
                            || text.contains(QStringLiteral("<!doctype"), Qt::CaseInsensitive);

    // 版本控制
    if (low.endsWith(QStringLiteral(".git/head")))
        return text.trimmed().startsWith(QStringLiteral("ref:"));
    if (low.endsWith(QStringLiteral(".git/index")))
        return res.body.startsWith("DIRC");
    if (low.endsWith(QStringLiteral(".git/config")))
        return text.contains(QStringLiteral("[core]"));
    if (low.contains(QStringLiteral(".git/logs/")))
        return text.contains(QStringLiteral("commit")) || text.contains(QStringLiteral(" HEAD"));
    if (low.endsWith(QStringLiteral(".git/commit_editmsg")))
        return !isHtmlPage;
    if (low.endsWith(QStringLiteral(".svn/wc.db")))
        return res.body.startsWith("SQLite format 3");
    if (low.endsWith(QStringLiteral(".ds_store")))
        return res.body.startsWith(QByteArray("\x00\x00\x00\x01", 4));
    if (low.startsWith(QStringLiteral("web-inf/")) || low.startsWith(QStringLiteral("meta-inf/")))
        return text.contains(QLatin1Char('<')) && !isHtmlPage;

    // 压缩包：看魔数，避免站点把 404 页当 200 返回
    if (low.endsWith(QStringLiteral(".zip")))
        return res.body.startsWith("PK");
    if (low.endsWith(QStringLiteral(".tar.gz")) || low.endsWith(QStringLiteral(".tgz")))
        return res.body.size() > 2 && static_cast<unsigned char>(res.body.at(0)) == 0x1f
               && static_cast<unsigned char>(res.body.at(1)) == 0x8b;

    // 数据库导出
    if (low.endsWith(QStringLiteral(".sql")))
        return text.contains(QStringLiteral("INSERT INTO"), Qt::CaseInsensitive)
               || text.contains(QStringLiteral("CREATE TABLE"), Qt::CaseInsensitive);

    // 配置文件：应当有 key=value，而不是 HTML 页面
    if (low.endsWith(QStringLiteral(".env")) || low.contains(QStringLiteral(".env.")))
        return !isHtmlPage && text.contains(QLatin1Char('='));
    if (low.endsWith(QStringLiteral(".htaccess")))
        return !isHtmlPage && text.contains(QStringLiteral("Rewrite"), Qt::CaseInsensitive);
    if (low.endsWith(QStringLiteral(".bash_history")))
        return !isHtmlPage && !text.trimmed().isEmpty();
    if (low.endsWith(QStringLiteral("dockerfile")))
        return !isHtmlPage && text.contains(QStringLiteral("FROM"), Qt::CaseInsensitive);

    // 备份的 PHP/源码：不应是站点渲染后的 HTML 页面
    if (low.endsWith(QStringLiteral(".bak")) || low.endsWith(QStringLiteral(".old"))
        || low.endsWith(QStringLiteral(".save")) || low.endsWith(QLatin1Char('~'))
        || low.endsWith(QStringLiteral(".swp")))
        return !isHtmlPage;

    return true;
}

/// 软 404 基准：随机路径的响应作为"不存在的页面"样本
struct Baseline {
    bool       valid  = false;
    int        status = 0;
    QByteArray body;
};

/// 与基准比对：内容一致，或状态码相同且长度接近、前缀高度相似 → 判为软 404
bool looksLikeSoft404(const Baseline &b, const HttpResponse &res)
{
    if (!b.valid)
        return false;
    if (res.statusCode != b.status)
        return false;
    if (res.body == b.body)
        return true;

    // 带随机 token 的 404 页长度会浮动，给 5%（至少 32 字节）容差
    const int tol = qMax(32, b.body.size() / 20);
    if (qAbs(res.body.size() - b.body.size()) > tol)
        return false;

    const int n = qMin(256, qMin(b.body.size(), res.body.size()));
    if (n <= 0)
        return false;
    int same = 0;
    for (int i = 0; i < n; ++i)
    {
        if (b.body.at(i) == res.body.at(i))
            ++same;
    }
    return same * 100 / n >= 90;
}

/// 从 robots.txt 提取 Disallow / Allow 路径（忽略通配规则）
QStringList parseRobotsPaths(const QString &body)
{
    QStringList out;
    static const QRegularExpression re(
        QStringLiteral("(?im)^\\s*(?:Disallow|Allow)\\s*:\\s*(\\S+)"));
    auto it = re.globalMatch(body);
    while (it.hasNext())
    {
        QString p = it.next().captured(1).trimmed();
        if (p.isEmpty() || p == QStringLiteral("/"))
            continue;
        if (p.contains(QLatin1Char('*')) || p.contains(QLatin1Char('$')))
            continue;  // 通配规则无法直接请求
        while (p.startsWith(QLatin1Char('/')))
            p = p.mid(1);
        if (!p.isEmpty())
            out << p;
    }
    out.removeDuplicates();
    return out;
}

/// 从 sitemap.xml 提取同域 URL（返回路径部分）
QStringList parseSitemapPaths(const QString &body, const QString &baseUrl)
{
    QStringList out;
    const QUrl base(baseUrl);
    static const QRegularExpression re(QStringLiteral("<loc>([^<]+)</loc>"),
                                       QRegularExpression::CaseInsensitiveOption);
    auto it = re.globalMatch(body);
    while (it.hasNext())
    {
        const QString raw = it.next().captured(1).trimmed();
        const QUrl u(raw);
        if (!u.isValid())
            continue;
        if (!u.host().isEmpty() && u.host().compare(base.host(), Qt::CaseInsensitive) != 0)
            continue;  // 只保留同域
        QString p = u.path();
        while (p.startsWith(QLatin1Char('/')))
            p = p.mid(1);
        if (!p.isEmpty() && !out.contains(p))
            out << p;
    }
    return out;
}

/// 提取页面中引用的同域 JS 文件（限 8 个，避免请求爆炸）
QStringList extractScriptSrcs(const QString &html, const QString &pageUrl)
{
    QStringList out;
    QUrl base(pageUrl);
    if (!base.path().endsWith(QLatin1Char('/')))
        base.setPath(base.path() + QLatin1Char('/'));

    static const QRegularExpression re(
        QStringLiteral("<script[^>]+src\\s*=\\s*[\"']([^\"']+)[\"']"),
        QRegularExpression::CaseInsensitiveOption);
    auto it = re.globalMatch(html);
    while (it.hasNext())
    {
        const QString src = it.next().captured(1).trimmed();
        if (src.isEmpty() || src.startsWith(QStringLiteral("data:")))
            continue;
        const QUrl u = base.resolved(QUrl(src));
        if (!u.isValid() || u.host().isEmpty())
            continue;
        if (u.host().compare(base.host(), Qt::CaseInsensitive) != 0)
            continue;
        if (!u.path().endsWith(QStringLiteral(".js"), Qt::CaseInsensitive))
            continue;
        const QString s = u.toString();
        if (!out.contains(s))
            out << s;
        if (out.size() >= 8)
            break;
    }
    return out;
}

/// 在文本中找 base64 编码的 flag（CTF 常见的藏法）
QStringList scanBase64Flags(const QString &text)
{
    QStringList out;
    static const QRegularExpression b64Re(QStringLiteral("[A-Za-z0-9+/]{12,}={0,2}"));
    auto it = b64Re.globalMatch(text);
    int  guard = 0;
    while (it.hasNext() && guard < 3000)
    {
        ++guard;
        const QString tok = it.next().captured(0);
        if (tok.size() % 4 == 1)
            continue;
        const QByteArray dec = QByteArray::fromBase64(tok.toLatin1());
        if (dec.isEmpty() || dec.size() > 4096)
            continue;
        const QString s = QString::fromUtf8(dec);
        if (!s.contains(QLatin1Char('{')) && !s.contains(QLatin1Char('}')))
            continue;  // flag 一定带花括号，先粗筛
        const auto m = flagRegex().match(s);
        if (m.hasMatch() && !out.contains(m.captured(0)))
            out << m.captured(0);
    }
    return out;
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
        add(QStringLiteral("base64: flag{demo_b64}"),
            QStringLiteral("CTF-flag"), QStringLiteral("高"), 85);
        add(joinUrl(base, QStringLiteral(".git/HEAD")),
            QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 95);
        add(joinUrl(base, QStringLiteral("backup.zip")),
            QStringLiteral("CTF-源码泄露"), QStringLiteral("高"), 90);
        add(joinUrl(base, QStringLiteral("admin/")) + QStringLiteral("  [403 受限]"),
            QStringLiteral("CTF-入口"), QStringLiteral("低"), 40);
        add(QStringLiteral("Disallow: /secret_dir/ (来自 robots.txt)"),
            QStringLiteral("CTF-robots"), QStringLiteral("中"), 60);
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

    /// 在一段文本里找 flag（含 base64 变体）
    auto addFlagsIn = [&](const QString &text, const QString &source,
                          const QString &strength, int conf) {
        auto it = flagRegex().globalMatch(text);
        int  guard = 0;
        while (it.hasNext() && guard++ < 50)
            addFinding(it.next().captured(0), source, strength, conf);
        for (const QString &b : scanBase64Flags(text))
            addFinding(QStringLiteral("base64: %1").arg(b),
                       QStringLiteral("CTF-flag"), QStringLiteral("高"), 85);
    };

    /// 分析一份 HTML（首页与探测命中的页面共用）
    auto analyzeHtml = [&](const QString &html, const QString &tag) {
        // flag 特征
        addFlagsIn(html, QStringLiteral("CTF-flag"), QStringLiteral("高"), 95);

        // HTML 注释
        static const QRegularExpression htmlComment(QStringLiteral("<!--([\\s\\S]*?)-->"));
        auto hc = htmlComment.globalMatch(html);
        int  commentGuard = 0;
        while (hc.hasNext() && commentGuard++ < 200)
        {
            const QString c = cleanSnippet(hc.next().captured(1));
            if (c.isEmpty())
                continue;
            const bool hint = looksHintful(c);
            addFinding(QStringLiteral("<!-- %1 -->").arg(c),
                       hint ? QStringLiteral("CTF-提示注释") : QStringLiteral("CTF-注释"),
                       hint ? QStringLiteral("中") : QStringLiteral("低"), hint ? 60 : 30);
        }

        // <script> 内的 JS 注释
        static const QRegularExpression scriptBlock(
            QStringLiteral("<script[^>]*>([\\s\\S]*?)</script>"));
        static const QRegularExpression jsLineComment(QStringLiteral("//([^\\r\\n]*)"));
        static const QRegularExpression jsBlockComment(QStringLiteral("/\\*([\\s\\S]*?)\\*/"));
        auto sb = scriptBlock.globalMatch(html);
        int  scriptGuard = 0;
        while (sb.hasNext() && scriptGuard++ < 30)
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
        int  hiddenGuard = 0;
        while (hi.hasNext() && hiddenGuard++ < 100)
        {
            const QString tagText = hi.next().captured(0);
            const auto    vm     = valueAttr.match(tagText);
            const QString val    = vm.hasMatch() ? cleanSnippet(vm.captured(1), 120) : QString();
            if (val.isEmpty())
                continue;
            const bool isFlag = flagRegex().match(val).hasMatch();
            addFinding(QStringLiteral("hidden: %1").arg(val),
                       isFlag ? QStringLiteral("CTF-flag") : QStringLiteral("CTF-隐藏字段"),
                       isFlag ? QStringLiteral("高") : QStringLiteral("低"), isFlag ? 90 : 30);
        }

        // 目录列表可访问
        if (html.contains(QStringLiteral("Index of /"), Qt::CaseInsensitive))
            addFinding(QStringLiteral("目录列表可访问（Index of /）%1").arg(tag),
                       QStringLiteral("CTF-信息"), QStringLiteral("低"), 35);

    };

    ctx.info(QStringLiteral("CTF 初步侦查：%1").arg(base));

    // ---- 1) 首页内容分析 ----
    QString     html;
    QStringList scriptUrls;
    const HttpResponse home = NetUtil::httpRequest(base, o.timeoutMs);
    if (home.statusCode > 0)
    {
        html = QString::fromUtf8(home.body);
        analyzeHtml(html, QStringLiteral("首页"));
        scriptUrls = extractScriptSrcs(html, base);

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
        if (!cookie.isEmpty())
        {
            if (flagRegex().match(cookie).hasMatch())
                addFinding(QStringLiteral("Set-Cookie: %1").arg(cleanSnippet(cookie, 160)),
                           QStringLiteral("CTF-flag"), QStringLiteral("高"), 90);
            else
                addFinding(QStringLiteral("Set-Cookie: %1").arg(cleanSnippet(cookie, 160)),
                           QStringLiteral("CTF-响应头"), QStringLiteral("信息"), 15);
        }
    }
    else
    {
        ctx.warn(QStringLiteral("首页无响应：%1").arg(
            home.errorString.isEmpty() ? QStringLiteral("连接失败") : home.errorString));
    }

    ctx.progress(1, 4);
    if (ctx.isCancelled())
        return;

    // ---- 2) 首页引用的同域 JS 文件分析 ----
    if (!scriptUrls.isEmpty())
    {
        ctx.info(QStringLiteral("分析 %1 个同域 JS 文件").arg(scriptUrls.size()));
        QFutureSynchronizer<void> sync;
        for (const QString &u : scriptUrls)
        {
            sync.addFuture(QtConcurrent::run(ctx.pool, [&, u]() {
                if (ctx.isCancelled())
                    return;
                const HttpResponse r = NetUtil::httpRequest(u, o.timeoutMs);
                if (r.statusCode != 200 || r.body.isEmpty())
                    return;
                const QString js = QString::fromUtf8(r.body);

                addFlagsIn(js, QStringLiteral("CTF-flag"), QStringLiteral("高"), 92);

                static const QRegularExpression jsLine(QStringLiteral("//([^\\r\\n]*)"));
                static const QRegularExpression jsBlock(
                    QStringLiteral("/\\*([\\s\\S]*?)\\*/"));
                auto collect = [&](const QRegularExpression &re) {
                    auto it = re.globalMatch(js);
                    int  guard = 0;
                    while (it.hasNext() && guard++ < 80)
                    {
                        const QString c = cleanSnippet(it.next().captured(1));
                        if (c.size() < 6)
                            continue;
                        const bool hint = looksHintful(c);
                        if (!hint && c.size() < 12)
                            continue;
                        addFinding(QStringLiteral("JS注释(%1): %2").arg(
                                       QUrl(u).fileName(), c),
                                   hint ? QStringLiteral("CTF-提示注释")
                                        : QStringLiteral("CTF-注释"),
                                   hint ? QStringLiteral("中") : QStringLiteral("低"),
                                   hint ? 55 : 25);
                    }
                };
                collect(jsLine);
                collect(jsBlock);
            }));
        }
        sync.waitForFinished();
    }

    ctx.progress(2, 4);
    if (ctx.isCancelled())
        return;

    // ---- 3) 固定 CTF 敏感路径探测 ----
    // 软 404 基准：随机路径若返回 200，记录响应作为"不存在"样本
    Baseline baseline;
    bool     forbiddenBaseline = false;  // 随机路径也返回 401/403 → 全站受限，403 无区分度
    {
        const QString rndPath = QStringLiteral("ctf-recon-%1.html")
                                    .arg(QRandomGenerator::global()->generate(), 8, 16,
                                         QLatin1Char('0'));
        const HttpResponse probe = NetUtil::httpRequest(joinUrl(base, rndPath), o.timeoutMs);
        if (probe.statusCode == 200)
        {
            baseline.valid  = true;
            baseline.status = 200;
            baseline.body   = probe.body;
        }
        else if (probe.statusCode == 401 || probe.statusCode == 403)
        {
            // 站点对任意路径都返回 403（WAF / 全站鉴权），此时 403 不能作为"存在"的证据
            forbiddenBaseline = true;
            ctx.info(QStringLiteral("目标对随机路径返回 %1，关闭 403/401 存在性判定")
                         .arg(probe.statusCode));
        }
    }

    /// 并发探测一组路径；命中的 HTML 页面会再做一层内容分析
    auto probeAll = [&](const QVector<ProbePath> &paths, const QString &stageTag, int stage) {
        if (paths.isEmpty())
            return;
        ctx.info(QStringLiteral("探测 %1 个路径（%2）").arg(paths.size()).arg(stageTag));

        QAtomicInt                done{0};
        const int                 total = paths.size();
        QFutureSynchronizer<void> sync;
        for (const ProbePath &p : paths)
        {
            sync.addFuture(QtConcurrent::run(ctx.pool, [&, p]() {
                if (ctx.isCancelled())
                    return;

                const QString      url = joinUrl(base, p.path);
                const HttpResponse res = NetUtil::httpRequest(url, o.timeoutMs);

                if (res.statusCode == 200 && !res.body.isEmpty())
                {
                    if (!looksLikeSoft404(baseline, res) && validateHit(p.path, res))
                    {
                        const bool isFlag =
                            flagRegex().match(QString::fromUtf8(res.body.left(4096))).hasMatch();
                        addFinding(url,
                                   isFlag ? QStringLiteral("CTF-flag") : p.source,
                                   isFlag ? QStringLiteral("高") : p.strength,
                                   isFlag ? 95 : p.confidence);

                        // 命中页面里的注释 / 隐藏字段也可能是提示，再做一层分析
                        if (!isFlag && res.isHtml() && res.body.size() < 512 * 1024)
                            analyzeHtml(QString::fromUtf8(res.body), url);
                    }
                }
                else if (!forbiddenBaseline && (res.statusCode == 403 || res.statusCode == 401)
                         && !looksLikeSoft404(baseline, res))
                {
                    // CTF 里 403 往往意味着"存在但目录禁止浏览"，是重要突破口
                    addFinding(QStringLiteral("%1  [%2 存在但受限]").arg(url).arg(res.statusCode),
                               p.source, QStringLiteral("低"), 40);
                }

                const int d = done.fetchAndAddRelaxed(1) + 1;
                if (d % 8 == 0 || d == total)
                    ctx.progress(stage, 4);
            }));
        }
        sync.waitForFinished();
    };

    probeAll(ctfPaths(), QStringLiteral("内置字典"), 2);

    ctx.progress(3, 4);
    if (ctx.isCancelled())
        return;

    // ---- 4) robots.txt / sitemap.xml 解析出的路径追加探测 ----
    QVector<ProbePath> derived;
    {
        const QStringList robotsCandidates = {QStringLiteral("robots.txt"),
                                             QStringLiteral("sitemap.xml")};
        for (const QString &name : robotsCandidates)
        {
            if (ctx.isCancelled())
                return;
            const HttpResponse r = NetUtil::httpRequest(joinUrl(base, name), o.timeoutMs);
            if (r.statusCode != 200 || r.body.isEmpty() || looksLikeSoft404(baseline, r))
                continue;
            if (!validateHit(name, r))
                continue;

            const QString text = QString::fromUtf8(r.body);
            QStringList   paths;
            if (name == QStringLiteral("robots.txt"))
            {
                paths = parseRobotsPaths(text);
                addFinding(joinUrl(base, name), QStringLiteral("CTF-提示文件"),
                           QStringLiteral("低"), 35);
            }
            else
            {
                paths = parseSitemapPaths(text, base);
                addFinding(joinUrl(base, name), QStringLiteral("CTF-提示文件"),
                           QStringLiteral("低"), 30);
            }

            for (const QString &p : paths)
            {
                if (derived.size() >= 40)
                    break;
                derived << ProbePath{p, name == QStringLiteral("robots.txt")
                                            ? QStringLiteral("CTF-robots")
                                            : QStringLiteral("CTF-sitemap"),
                                     QStringLiteral("中"), 60};
            }
        }
    }

    if (!derived.isEmpty())
    {
        // 已在固定探测中命中过的路径不必重复请求
        QSet<QString> already;
        for (const ProbePath &p : ctfPaths())
            already.insert(p.path.toLower());
        QVector<ProbePath> extra;
        for (const ProbePath &p : derived)
        {
            if (already.contains(p.path.toLower()))
                continue;
            already.insert(p.path.toLower());
            extra << p;
        }
        if (!extra.isEmpty())
            probeAll(extra, QStringLiteral("robots/sitemap 衍生"), 3);
    }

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

    int highCount = 0;
    for (const UrlRecord &r : findings)
    {
        if (r.strength == QStringLiteral("高"))
            ++highCount;
    }

    ctx.progress(4, 4);
    ctx.addUrls(findings);
    ctx.ok(QStringLiteral("CTF 初步侦查完成，发现 %1 条线索（高强度 %2 条）")
               .arg(findings.size())
               .arg(highCount));
}

} // namespace src
