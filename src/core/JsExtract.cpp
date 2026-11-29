#include "core/JsExtract.h"
#include "core/NoiseFilter.h"

#include <QRegularExpression>
#include <QRegularExpressionMatchIterator>
#include <QSet>
#include <QUrl>

namespace src {
namespace jsx {

namespace {

/// 单次扫描的正文上限，避免超大文件拖慢爬虫
constexpr int kScanLimit = 1024 * 1024;

/// 每一类线索的单页输出上限，避免噪声淹没结果
constexpr int kMaxItems = 120;

/// 去重后追加：已存在或超过上限时直接忽略
void appendUnique(QStringList &out, QSet<QString> &seen, const QString &item)
{
    if (item.isEmpty() || out.size() >= kMaxItems || seen.contains(item))
        return;
    seen.insert(item);
    out << item;
}

/// 把候选地址规范化为绝对 http(s) 地址，无效返回空
QString toAbsolute(const QString &baseUrl, const QString &raw)
{
    const QString v = raw.trimmed();
    if (v.isEmpty())
        return QString();

    // 模板变量占位（${API} / {{base}}）不是可直接请求的地址
    if (v.contains(QStringLiteral("${")) || v.contains(QStringLiteral("{{"))
        || v.contains(QStringLiteral("process.env.")))
        return QString();

    const QString low = v.toLower();
    if (low.startsWith(QStringLiteral("javascript:"))
        || low.startsWith(QStringLiteral("mailto:"))
        || low.startsWith(QStringLiteral("data:"))
        || low.startsWith(QStringLiteral("blob:"))
        || low.startsWith(QStringLiteral("tel:"))
        || low.startsWith(QStringLiteral("#")))
        return QString();

    QUrl url = QUrl(baseUrl).resolved(QUrl(v));
    if (!url.isValid())
        return QString();
    if (url.scheme() != QLatin1String("http") && url.scheme() != QLatin1String("https"))
        return QString();
    url.setFragment(QString());
    return url.toString();
}

/// 静态资源与 SourceMap 后缀：不作为接口地址产出，避免噪声
bool isStaticAsset(const QString &path)
{
    static const QStringList exts = {
        QStringLiteral(".png"), QStringLiteral(".jpg"), QStringLiteral(".jpeg"),
        QStringLiteral(".gif"), QStringLiteral(".webp"), QStringLiteral(".svg"),
        QStringLiteral(".ico"), QStringLiteral(".bmp"), QStringLiteral(".css"),
        QStringLiteral(".woff"), QStringLiteral(".woff2"), QStringLiteral(".ttf"),
        QStringLiteral(".eot"), QStringLiteral(".mp4"), QStringLiteral(".mp3"),
        QStringLiteral(".map")
    };
    const QString low = path.toLower();
    for (const QString &e : exts)
    {
        if (low.endsWith(e))
            return true;
    }
    return false;
}

/// 提取主机名的根域名（朴素实现，兼容 com.cn / co.uk 等双级后缀）
QString rootDomain(const QString &host)
{
    const QStringList parts = host.toLower().split(QLatin1Char('.'), Qt::SkipEmptyParts);
    if (parts.size() < 2)
        return host.toLower();

    static const QStringList twoLevelSuffix = {
        QStringLiteral("com.cn"), QStringLiteral("net.cn"), QStringLiteral("org.cn"),
        QStringLiteral("gov.cn"), QStringLiteral("com.hk"), QStringLiteral("com.tw"),
        QStringLiteral("co.uk"), QStringLiteral("co.jp"), QStringLiteral("com.au")
    };

    if (parts.size() >= 3)
    {
        const QString lastTwo = parts.at(parts.size() - 2) + QLatin1Char('.') + parts.last();
        if (twoLevelSuffix.contains(lastTwo))
            return parts.at(parts.size() - 3) + QLatin1Char('.') + lastTwo;
    }
    return parts.at(parts.size() - 2) + QLatin1Char('.') + parts.last();
}

/// 从查询串中拆出参数名（跳过模板占位与空段）
QStringList paramNamesOf(const QString &query)
{
    QStringList names;
    const QStringList segs = query.split(QLatin1Char('&'), Qt::SkipEmptyParts);
    for (const QString &seg : segs)
    {
        const QString name = seg.section(QLatin1Char('='), 0, 0).trimmed();
        if (name.isEmpty() || name.contains(QLatin1Char('$')) || name.contains(QLatin1Char('{')))
            continue;
        names << name;
    }
    return names;
}

/// 邮箱后缀黑名单：这些命中往往是文件名而非邮箱
const QSet<QString> &badMailTld()
{
    static const QSet<QString> set = {
        QStringLiteral("png"), QStringLiteral("jpg"), QStringLiteral("jpeg"),
        QStringLiteral("gif"), QStringLiteral("svg"), QStringLiteral("webp"),
        QStringLiteral("ico"), QStringLiteral("css"), QStringLiteral("js"),
        QStringLiteral("json"), QStringLiteral("map"), QStringLiteral("min"),
        QStringLiteral("woff"), QStringLiteral("woff2"), QStringLiteral("ttf")
    };
    return set;
}

/// 占位 / 第三方邮箱域名黑名单
const QStringList &badMailDomain()
{
    static const QStringList list = {
        QStringLiteral("example.com"), QStringLiteral("example.org"),
        QStringLiteral("example.net"), QStringLiteral("test.com"),
        QStringLiteral("domain.com"), QStringLiteral("yourdomain.com"),
        QStringLiteral("email.com"), QStringLiteral("sentry.io"),
        QStringLiteral("test.cn"), QStringLiteral("example.cn"),
        QStringLiteral("xxx.com"), QStringLiteral("aaa.com")
    };
    return list;
}

} // namespace

QStringList extractEndpoints(const QByteArray &body, const QString &baseUrl)
{
    QStringList out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));

    // 1) 引号 / 反引号包裹、带前导斜杠的接口路径，聚焦常见 API 前缀
    static const QRegularExpression pathRe(
        QStringLiteral("[\"'`](/(?:api|rest|graphql|gql|open|gateway|admin|manage|console|"
                       "account|auth|login|logout|user|users|system|order|orders|pay|payment|"
                       "upload|download|file|files|service|services|internal|actuator|swagger|"
                       "druid|monitor|config|query|search|report|stat|status|data|v[0-9])"
                       "[a-zA-Z0-9_\\-./?=&%:#~+]*)[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    // 2) 缺省前导斜杠的接口路径（api/v1/xxx、rest/xxx）
    static const QRegularExpression relRe(
        QStringLiteral("[\"'`]((?:api|rest|graphql)/[a-zA-Z0-9_\\-./?=&%:#~+]{2,})[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    // 3) fetch / axios / XMLHttpRequest.open 等调用目标（含模板字符串）
    static const QRegularExpression callRe(
        QStringLiteral("(?:fetch|axios(?:\\.[a-z]+)?|\\.open)\\s*\\(\\s*[\"'`]([^\"'`\\s]{2,})[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    // 4) JS 中的绝对 / 协议相对地址
    static const QRegularExpression absRe(
        QStringLiteral("[\"'`]((?:https?:)?//[a-z0-9\\-._]+(?::[0-9]{1,5})?"
                       "(?:/[^\"'`\\s<>]*)?)[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    auto collect = [&](const QRegularExpression &re) {
        QRegularExpressionMatchIterator it = re.globalMatch(text);
        while (it.hasNext())
        {
            const QRegularExpressionMatch m = it.next();
            const QString abs = toAbsolute(baseUrl, m.captured(1));
            if (abs.isEmpty())
                continue;
            if (isStaticAsset(QUrl(abs).path()))
                continue;
            appendUnique(out, seen, abs);
        }
    };

    collect(pathRe);
    collect(relRe);
    collect(callRe);
    collect(absRe);

    return out;
}

QStringList extractSecrets(const QByteArray &body)
{
    QStringList out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));

    // 常见凭据键值对
    static const QRegularExpression kvRe(
        QStringLiteral("(?:api[_-]?key|apikey|app[_-]?key|app[_-]?secret|access[_-]?key(?:[_-]?id)?|"
                       "secret[_-]?(?:key|access[_-]?key)|access[_-]?secret|client[_-]?secret|"
                       "private[_-]?key|refresh[_-]?token|id[_-]?token|session[_-]?token|"
                       "csrf[_-]?token|auth[_-]?token|access[_-]?token|secret|token|"
                       "password|passwd|pwd|passphrase|credential)"
                       "[a-z0-9_\\-]*[\"'`]?\\s*[:=]\\s*[\"'`]([A-Za-z0-9_\\-./+=:@$]{6,120})[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    QRegularExpressionMatchIterator kv = kvRe.globalMatch(text);
    while (kv.hasNext())
    {
        const QRegularExpressionMatch m = kv.next();
        QString name = m.captured(0).section(QLatin1Char(':'), 0, 0)
                           .section(QLatin1Char('='), 0, 0).trimmed();
        name.remove(QLatin1Char('"'));
        name.remove(QLatin1Char('\''));
        name.remove(QLatin1Char('`'));
        appendUnique(out, seen, QStringLiteral("%1 = %2").arg(name, m.captured(1)));
    }

    // 固定格式的令牌 / 密钥 / 连接串
    static const QRegularExpression jwtRe(
        QStringLiteral("\\b(eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{4,})\\b"));
    static const QRegularExpression gcpRe(
        QStringLiteral("\\b(AIza[0-9A-Za-z_\\-]{35})\\b"));
    static const QRegularExpression ghRe(
        QStringLiteral("\\b(gh[pousr]_[A-Za-z0-9]{30,})\\b"));
    static const QRegularExpression slackRe(
        QStringLiteral("\\b(xox[baprs]-[A-Za-z0-9\\-]{10,})\\b"));
    static const QRegularExpression stripeRe(
        QStringLiteral("\\b((?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{16,})\\b"));
    static const QRegularExpression akRe(
        QStringLiteral("\\b(AKIA[0-9A-Z]{16})\\b"));
    static const QRegularExpression pkRe(
        QStringLiteral("(-----BEGIN [A-Z ]{0,24}PRIVATE KEY-----)"));
    static const QRegularExpression bearerRe(
        QStringLiteral("(?i)\\b(?:Bearer|Token)\\s+([A-Za-z0-9_\\-.]{20,})"));
    static const QRegularExpression dbRe(
        QStringLiteral("\\b((?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\\+srv)?|redis|amqp|jdbc)"
                       ":{1,2}/?[^\\s\"'`<>]{4,160})"),
        QRegularExpression::CaseInsensitiveOption);

    auto scan = [&](const QRegularExpression &re, const QString &label) {
        QRegularExpressionMatchIterator it = re.globalMatch(text);
        while (it.hasNext())
            appendUnique(out, seen, QStringLiteral("%1 = %2").arg(label, it.next().captured(1)));
    };

    scan(jwtRe,    QStringLiteral("JWT"));
    scan(gcpRe,    QStringLiteral("Google API Key"));
    scan(ghRe,     QStringLiteral("GitHub Token"));
    scan(slackRe,  QStringLiteral("Slack Token"));
    scan(stripeRe, QStringLiteral("Stripe Key"));
    scan(akRe,     QStringLiteral("AWS AccessKeyId"));
    scan(pkRe,     QStringLiteral("私钥文件头"));
    scan(bearerRe, QStringLiteral("Bearer Token"));
    scan(dbRe,     QStringLiteral("数据库连接串"));

    return out;
}

QStringList extractSourceMaps(const QByteArray &body, const QString &baseUrl)
{
    QStringList out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));

    // //# sourceMappingURL=app.js.map 或 /*# sourceMappingURL=... */
    static const QRegularExpression refRe(
        QStringLiteral("sourceMappingURL\\s*=\\s*([^\\s*\"'`]+)"),
        QRegularExpression::CaseInsensitiveOption);

    // 正文中任意位置出现的 .js.map 字面量
    static const QRegularExpression mapRe(
        QStringLiteral("[\"'`]([^\"'`\\s]+\\.js\\.map)[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    auto collect = [&](const QRegularExpression &re) {
        QRegularExpressionMatchIterator it = re.globalMatch(text);
        while (it.hasNext())
        {
            const QString v = it.next().captured(1).trimmed();
            const QString abs = toAbsolute(baseUrl, v);
            if (!abs.isEmpty())
                appendUnique(out, seen, abs);
        }
    };

    collect(refRe);
    collect(mapRe);
    return out;
}

QStringList extractInfoLeaks(const QByteArray &body, const QString &baseUrl)
{
    QStringList out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));

    // 1) 邮箱（顶级域必须为纯字母，过滤静态资源后缀与占位域名）
    static const QRegularExpression mailRe(
        QStringLiteral("\\b([A-Za-z0-9._%+\\-]{1,64}@(?:[A-Za-z0-9\\-]+\\.)+[A-Za-z]{2,})\\b"));

    QRegularExpressionMatchIterator mail = mailRe.globalMatch(text);
    while (mail.hasNext())
    {
        const QString v = mail.next().captured(1);
        const QString domain = v.section(QLatin1Char('@'), 1).toLower();
        if (badMailTld().contains(domain.section(QLatin1Char('.'), -1)))
            continue;

        bool placeholder = false;
        for (const QString &d : badMailDomain())
        {
            if (domain == d || domain.endsWith(QLatin1Char('.') + d))
            {
                placeholder = true;
                break;
            }
        }
        if (placeholder)
            continue;

        appendUnique(out, seen, QStringLiteral("邮箱: %1").arg(v));
    }

    // 2) 中国手机号
    static const QRegularExpression phoneRe(
        QStringLiteral("(?<![0-9])1[3-9][0-9]{9}(?![0-9])"));

    QRegularExpressionMatchIterator phone = phoneRe.globalMatch(text);
    while (phone.hasNext())
        appendUnique(out, seen, QStringLiteral("手机号: %1").arg(phone.next().captured(0)));

    // 3) 内网 / 回环 IP
    static const QRegularExpression lanRe(
        QStringLiteral("(?<![0-9.])(?:10\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}"
                       "|172\\.(?:1[6-9]|2[0-9]|3[01])\\.[0-9]{1,3}\\.[0-9]{1,3}"
                       "|192\\.168\\.[0-9]{1,3}\\.[0-9]{1,3}"
                       "|127\\.0\\.0\\.1)(?![0-9.])"));

    QRegularExpressionMatchIterator lan = lanRe.globalMatch(text);
    while (lan.hasNext())
        appendUnique(out, seen, QStringLiteral("内网IP: %1").arg(lan.next().captured(0)));

    // 4) 与目标同根域名的子域名（含协议相对地址与裸主机名）
    const QString baseHost = QUrl(baseUrl).host().toLower();
    const QString root = baseHost.isEmpty() ? QString() : rootDomain(baseHost);

    if (!root.isEmpty())
    {
        static const QRegularExpression hostRe(
            QStringLiteral("(?:https?:)?//([a-z0-9\\-._]+\\.[a-z]{2,})"),
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression bareHostRe(
            QStringLiteral("(?<!@)\\b([a-z0-9][a-z0-9\\-]{0,62}(?:\\.[a-z0-9\\-]{1,63}){1,3}\\.[a-z]{2,})\\b"),
            QRegularExpression::CaseInsensitiveOption);

        auto scanHost = [&](const QRegularExpression &re) {
            QRegularExpressionMatchIterator it = re.globalMatch(text);
            while (it.hasNext())
            {
                const QString h = it.next().captured(1).toLower();
                if (h == baseHost)
                    continue;
                if (!h.endsWith(QLatin1Char('.') + root))
                    continue;
                if (badMailTld().contains(h.section(QLatin1Char('.'), -1)))
                    continue;
                appendUnique(out, seen, QStringLiteral("子域名: %1").arg(h));
            }
        };

        scanHost(hostRe);
        scanHost(bareHostRe);
    }

    // 5) 内网 / 开发环境主机名
    static const QRegularExpression internalRe(
        QStringLiteral("(?<!@)\\b([a-z0-9][a-z0-9\\-]{0,62}\\.(?:internal|local|intranet|corp|lan))\\b"),
        QRegularExpression::CaseInsensitiveOption);

    QRegularExpressionMatchIterator internal = internalRe.globalMatch(text);
    while (internal.hasNext())
        appendUnique(out, seen, QStringLiteral("内网主机: %1").arg(internal.next().captured(1)));

    return out;
}

QStringList extractParamNames(const QByteArray &body)
{
    QStringList out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));

    // 1) 含查询串的地址字面量
    static const QRegularExpression urlRe(
        QStringLiteral("[\"'`]([^\"'`\\s]{2,300}\\?[^\"'`\\s]{1,300})"));

    QRegularExpressionMatchIterator url = urlRe.globalMatch(text);
    while (url.hasNext() && out.size() < kMaxItems)
    {
        const QString query = url.next().captured(1).section(QLatin1Char('?'), 1);
        for (const QString &n : paramNamesOf(query))
            appendUnique(out, seen, n);
    }

    // 2) URLSearchParams("a=1&b=2")
    static const QRegularExpression uspRe(
        QStringLiteral("URLSearchParams\\s*\\(\\s*[\"'`]([^\"'`]{2,300})[\"'`]"));

    QRegularExpressionMatchIterator usp = uspRe.globalMatch(text);
    while (usp.hasNext() && out.size() < kMaxItems)
    {
        for (const QString &n : paramNamesOf(usp.next().captured(1)))
            appendUnique(out, seen, n);
    }

    // 3) 请求参数对象的键名：params / data / payload / body / query
    static const QRegularExpression objRe(
        QStringLiteral("(?:params|data|payload|body|query)\\s*[:=]\\s*\\{([^}]{1,400})\\}"));
    static const QRegularExpression keyRe(
        QStringLiteral("(?:^|[,{])\\s*[\"'`]?([A-Za-z_$][A-Za-z0-9_$]{0,40})[\"'`]?\\s*:"));

    QRegularExpressionMatchIterator obj = objRe.globalMatch(text);
    while (obj.hasNext() && out.size() < kMaxItems)
    {
        const QString inner = obj.next().captured(1);
        QRegularExpressionMatchIterator key = keyRe.globalMatch(inner);
        while (key.hasNext() && out.size() < kMaxItems)
            appendUnique(out, seen, key.next().captured(1));
    }

    return out;
}

// ---------------- 带证据强度的分级提取 ----------------

int confidenceOf(const QString &strength)
{
    if (strength == QStringLiteral("高"))   return 90;
    if (strength == QStringLiteral("中"))   return 65;
    if (strength == QStringLiteral("低"))   return 35;
    if (strength == QStringLiteral("信息")) return 15;
    return 0;
}

int strengthLevel(const QString &strength)
{
    if (strength == QStringLiteral("高"))   return 3;
    if (strength == QStringLiteral("中"))   return 2;
    if (strength == QStringLiteral("低"))   return 1;
    return 0;
}

/// 令牌类别 → 证据强度。格式越专属、越难伪造，强度越高
static QString strengthOfSecret(const QString &label)
{
    static const QSet<QString> high = {
        QStringLiteral("JWT"), QStringLiteral("Google API Key"), QStringLiteral("GitHub Token"),
        QStringLiteral("Slack Token"), QStringLiteral("AWS AccessKeyId"),
        QStringLiteral("私钥文件头"), QStringLiteral("数据库连接串")
    };
    static const QSet<QString> medium = {
        QStringLiteral("Stripe Key"), QStringLiteral("Bearer Token"),
        QStringLiteral("client_secret"), QStringLiteral("app_secret"),
        QStringLiteral("access_secret"), QStringLiteral("private_key")
    };
    if (high.contains(label))
        return QStringLiteral("高");
    if (medium.contains(label))
        return QStringLiteral("中");
    // 通用 kv 命中（形如 "token = xxx"）多为配置占位或示例，强度偏低
    return QStringLiteral("低");
}

QVector<Finding> extractSecretsGraded(const QByteArray &body)
{
    QVector<Finding> out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));

    // 格式专属令牌：命中即高置信，按类型分级
    struct Rule { QRegularExpression re; QString label; };
    static const QVector<Rule> rules = {
        { QRegularExpression(QStringLiteral("\\b(eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{4,})\\b")), QStringLiteral("JWT") },
        { QRegularExpression(QStringLiteral("\\b(AIza[0-9A-Za-z_\\-]{35})\\b")), QStringLiteral("Google API Key") },
        { QRegularExpression(QStringLiteral("\\b(gh[pousr]_[A-Za-z0-9]{30,})\\b")), QStringLiteral("GitHub Token") },
        { QRegularExpression(QStringLiteral("\\b(xox[baprs]-[A-Za-z0-9\\-]{10,})\\b")), QStringLiteral("Slack Token") },
        { QRegularExpression(QStringLiteral("\\b((?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{16,})\\b")), QStringLiteral("Stripe Key") },
        { QRegularExpression(QStringLiteral("\\b(AKIA[0-9A-Z]{16})\\b")), QStringLiteral("AWS AccessKeyId") },
        { QRegularExpression(QStringLiteral("(-----BEGIN [A-Z ]{0,24}PRIVATE KEY-----)")), QStringLiteral("私钥文件头") },
        { QRegularExpression(QStringLiteral("(?:\\bBearer|Token)\\s+([A-Za-z0-9_\\-.]{20,})")), QStringLiteral("Bearer Token") },
        { QRegularExpression(QStringLiteral("\\b((?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\\+srv)?|redis|amqp|jdbc):{1,2}/?[^\\s\"'`<>]{4,160})"), QRegularExpression::CaseInsensitiveOption), QStringLiteral("数据库连接串") }
    };

    for (const Rule &rule : rules)
    {
        QRegularExpressionMatchIterator it = rule.re.globalMatch(text);
        while (it.hasNext())
        {
            const QString value = it.next().captured(1);
            const QString item = QStringLiteral("%1 = %2").arg(rule.label, value);
            if (seen.contains(item))
                continue;
            // 噪声值（占位 / 模板变量 / 重复字符）直接丢弃
            if (noise::isNoiseValue(item))
                continue;

            QString strength = strengthOfSecret(rule.label);
            // 测试 / 沙箱密钥降级：sk_test_ / pk_test_ / rk_test_ 等不是可用的生产凭据
            const QString low = value.toLower();
            if (low.contains(QStringLiteral("_test_")) || low.contains(QStringLiteral("sandbox"))
                || low.contains(QStringLiteral("example")))
                strength = QStringLiteral("低");
            seen.insert(item);
            out.push_back(Finding(item, strength, confidenceOf(strength)));
        }
    }

    // 通用凭据键值：强度低，需人工复核，且过滤占位值
    static const QRegularExpression kvRe(
        QStringLiteral("(?:api[_-]?key|apikey|app[_-]?key|access[_-]?key(?:[_-]?id)?|"
                       "secret[_-]?(?:key|access[_-]?key)|client[_-]?secret|private[_-]?key|"
                       "access[_-]?token|auth[_-]?token|refresh[_-]?token|session[_-]?token|"
                       "password|passwd|pwd)"
                       "[a-z0-9_\\-]*[\"'`]?\\s*[:=]\\s*[\"'`]([A-Za-z0-9_\\-./+=:@$]{8,120})[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    QRegularExpressionMatchIterator kv = kvRe.globalMatch(text);
    while (kv.hasNext())
    {
        const QRegularExpressionMatch m = kv.next();
        QString name = m.captured(0).section(QLatin1Char(':'), 0, 0)
                           .section(QLatin1Char('='), 0, 0).trimmed();
        name.remove(QLatin1Char('"'));
        name.remove(QLatin1Char('\''));
        name.remove(QLatin1Char('`'));
        const QString item = QStringLiteral("%1 = %2").arg(name, m.captured(1));
        if (seen.contains(item))
            continue;
        if (noise::isNoiseValue(item))
            continue;
        seen.insert(item);
        // 键名带 secret/key/token 等强语义时提升为中，其余为低
        const QString lowName = name.toLower();
        const QString strength = (lowName.contains(QStringLiteral("secret"))
                                  || lowName.contains(QStringLiteral("private"))
                                  || lowName.contains(QStringLiteral("password")))
                                     ? QStringLiteral("中") : QStringLiteral("低");
        out.push_back(Finding(item, strength, confidenceOf(strength)));
    }
    return out;
}

QVector<Finding> extractSourceMapsGraded(const QByteArray &body, const QString &baseUrl)
{
    QVector<Finding> out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));
    static const QRegularExpression refRe(
        QStringLiteral("sourceMappingURL\\s*=\\s*([^\\s*\"'`]+)"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression mapRe(
        QStringLiteral("[\"'`]([^\"'`\\s]+\\.js\\.map)[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    auto collect = [&](const QRegularExpression &re, const QString &strength, int conf) {
        QRegularExpressionMatchIterator it = re.globalMatch(text);
        while (it.hasNext())
        {
            const QString abs = toAbsolute(baseUrl, it.next().captured(1).trimmed());
            if (abs.isEmpty() || seen.contains(abs))
                continue;
            seen.insert(abs);
            out.push_back(Finding(abs, strength, conf));
        }
    };
    // sourceMappingURL 注释是确凿引用，强度中；正文中裸 .js.map 字面量可能是示例，强度低
    collect(refRe, QStringLiteral("中"), confidenceOf(QStringLiteral("中")));
    collect(mapRe, QStringLiteral("低"), confidenceOf(QStringLiteral("低")));
    return out;
}

QVector<Finding> extractInfoLeaksGraded(const QByteArray &body, const QString &baseUrl)
{
    QVector<Finding> out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));

    auto push = [&](const QString &label, const QString &value, const QString &strength) {
        const QString item = label + value;
        if (seen.contains(item))
            return;
        seen.insert(item);
        out.push_back(Finding(item, strength, confidenceOf(strength)));
    };

    // 内网 IP / 内网主机：明确暴露内部信息，中
    static const QRegularExpression lanRe(
        QStringLiteral("(?<![0-9.])(?:10\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}"
                       "|172\\.(?:1[6-9]|2[0-9]|3[01])\\.[0-9]{1,3}\\.[0-9]{1,3}"
                       "|192\\.168\\.[0-9]{1,3}\\.[0-9]{1,3}|127\\.0\\.0\\.1)(?![0-9.])"));
    QRegularExpressionMatchIterator lan = lanRe.globalMatch(text);
    while (lan.hasNext())
        push(QStringLiteral("内网IP: "), lan.next().captured(0), QStringLiteral("中"));

    // 手机号：格式唯一，中；但过滤常见文档示例号
    static const QSet<QString> demoPhones = {
        QStringLiteral("13800138000"), QStringLiteral("13900000000"),
        QStringLiteral("12345678901"), QStringLiteral("11111111111"),
        QStringLiteral("18888888888"), QStringLiteral("15000000000")
    };
    static const QRegularExpression phoneRe(
        QStringLiteral("(?<![0-9])1[3-9][0-9]{9}(?![0-9])"));
    QRegularExpressionMatchIterator phone = phoneRe.globalMatch(text);
    while (phone.hasNext())
    {
        const QString v = phone.next().captured(0);
        if (demoPhones.contains(v))
            continue;
        push(QStringLiteral("手机号: "), v, QStringLiteral("中"));
    }

    // 邮箱：可能是公开联系邮箱，低
    static const QRegularExpression mailRe(
        QStringLiteral("\\b([A-Za-z0-9._%+\\-]{1,64}@(?:[A-Za-z0-9\\-]+\\.)+[A-Za-z]{2,})\\b"));
    QRegularExpressionMatchIterator mail = mailRe.globalMatch(text);
    while (mail.hasNext())
    {
        const QString v = mail.next().captured(1);
        const QString domain = v.section(QLatin1Char('@'), 1).toLower();
        if (badMailTld().contains(domain.section(QLatin1Char('.'), -1)))
            continue;
        bool placeholder = false;
        for (const QString &d : badMailDomain())
        {
            if (domain == d || domain.endsWith(QLatin1Char('.') + d)) { placeholder = true; break; }
        }
        if (!placeholder)
            push(QStringLiteral("邮箱: "), v, QStringLiteral("低"));
    }

    // 同根子域名：低（大量来自静态资源 / 链接，需复核）
    const QString baseHost = QUrl(baseUrl).host().toLower();
    const QString root = baseHost.isEmpty() ? QString() : rootDomain(baseHost);
    if (!root.isEmpty())
    {
        static const QRegularExpression hostRe(
            QStringLiteral("(?:https?:)?//([a-z0-9\\-._]+\\.[a-z]{2,})"),
            QRegularExpression::CaseInsensitiveOption);
        QRegularExpressionMatchIterator it = hostRe.globalMatch(text);
        while (it.hasNext())
        {
            const QString h = it.next().captured(1).toLower();
            if (h == baseHost || !h.endsWith(QLatin1Char('.') + root))
                continue;
            if (badMailTld().contains(h.section(QLatin1Char('.'), -1)))
                continue;
            push(QStringLiteral("子域名: "), h, QStringLiteral("低"));
        }
    }
    return out;
}

QVector<Finding> extractEndpointsGraded(const QByteArray &body, const QString &baseUrl)
{
    QVector<Finding> out;
    QSet<QString> seen;
    const QString text = QString::fromUtf8(body.left(kScanLimit));

    static const QRegularExpression pathRe(
        QStringLiteral("[\"'`](/(?:api|rest|graphql|gql|open|gateway|admin|manage|console|"
                       "account|auth|login|user|users|system|order|orders|pay|payment|upload|"
                       "download|file|files|service|services|internal|actuator|swagger|druid|"
                       "monitor|config|query|search|report|stat|status|data|v[0-9])"
                       "[a-zA-Z0-9_\\-./?=&%:#~+]*)[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression callRe(
        QStringLiteral("(?:fetch|axios(?:\\.[a-z]+)?|\\.open)\\s*\\(\\s*[\"'`]([^\"'`\\s]{2,200})[\"'`]"),
        QRegularExpression::CaseInsensitiveOption);

    auto collect = [&](const QRegularExpression &re, const QString &strength) {
        QRegularExpressionMatchIterator it = re.globalMatch(text);
        const int conf = confidenceOf(strength);
        while (it.hasNext())
        {
            const QString abs = toAbsolute(baseUrl, it.next().captured(1));
            if (abs.isEmpty() || seen.contains(abs) || isStaticAsset(QUrl(abs).path()))
                continue;
            seen.insert(abs);
            out.push_back(Finding(abs, strength, conf));
        }
    };
    // fetch/axios 调用目标是实际使用的接口，强度中；仅字面量路径为低
    collect(callRe, QStringLiteral("中"));
    collect(pathRe, QStringLiteral("低"));
    return out;
}

} // namespace jsx
} // namespace src
