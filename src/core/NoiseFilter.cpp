#include "core/NoiseFilter.h"

#include <QSet>
#include <QStringList>
#include <QUrl>

namespace src {
namespace noise {

namespace {

/// 第三方统计 / 公共资源域名清单：这些域名下的资源对目标无分析价值
const QStringList &thirdPartyHosts()
{
    static const QStringList list = {
        QStringLiteral("google-analytics.com"),
        QStringLiteral("googletagmanager.com"),
        QStringLiteral("doubleclick.net"),
        QStringLiteral("gstatic.com"),
        QStringLiteral("googleapis.com"),
        QStringLiteral("fonts.googleapis.com"),
        QStringLiteral("jsdelivr.net"),
        QStringLiteral("unpkg.com"),
        QStringLiteral("cdnjs.cloudflare.com"),
        QStringLiteral("bootcdn.net"),
        QStringLiteral("staticfile.org"),
        QStringLiteral("bootstrapcdn.com"),
        QStringLiteral("maxcdn.com"),
        QStringLiteral("jquery.com"),
        QStringLiteral("w3.org"),
        QStringLiteral("schema.org"),
        QStringLiteral("gravatar.com"),
        QStringLiteral("cloudflare.com"),
        // 国内统计 / 推送 / 广告 SDK 域名：与目标资产无关，收集进来只会淹没结果
        QStringLiteral("hm.baidu.com"),       // 百度统计
        QStringLiteral("cnzz.com"),           // 友盟/CNZZ 统计
        QStringLiteral("umeng.com"),          // 友盟
        QStringLiteral("51.la"),              // 我要啦统计
        QStringLiteral("bdstatic.com"),       // 百度静态资源
        QStringLiteral("baidustatic.com"),
        QStringLiteral("gtimg.com")           // 腾讯统计静态资源
    };
    return list;
}

/// 占位 / 示例域名清单：文档与脚手架里的假域名，命中基本可判定为噪声
const QStringList &placeholderHosts()
{
    static const QStringList list = {
        QStringLiteral("example.com"),
        QStringLiteral("example.org"),
        QStringLiteral("example.net"),
        QStringLiteral("test.com"),
        QStringLiteral("yourdomain.com"),
        QStringLiteral("domain.com"),
        QStringLiteral("foo.com"),
        QStringLiteral("bar.com"),
        QStringLiteral("localhost.com")
    };
    return list;
}

/// 无意义占位值清单（大小写不敏感）
const QSet<QString> &placeholderWords()
{
    static const QSet<QString> set = {
        QStringLiteral("undefined"), QStringLiteral("null"),       QStringLiteral("true"),
        QStringLiteral("false"),     QStringLiteral("nan"),        QStringLiteral("none"),
        QStringLiteral("empty"),     QStringLiteral("changeme"),   QStringLiteral("change_me"),
        QStringLiteral("example"),   QStringLiteral("placeholder"), QStringLiteral("your_value"),
        QStringLiteral("your_value_here"), QStringLiteral("sample"), QStringLiteral("demo"),
        QStringLiteral("dummy"),     QStringLiteral("test"),       QStringLiteral("todo"),
        QStringLiteral("fixme"),     QStringLiteral("xxxxxx"),     QStringLiteral("******"),
        QStringLiteral("000000"),    QStringLiteral("your_key"),   QStringLiteral("your_token"),
        QStringLiteral("your_secret"), QStringLiteral("your_api_key"),
        QStringLiteral("api_key_here"), QStringLiteral("token_here"),
        QStringLiteral("insert_key_here"), QStringLiteral("replace_me")
    };
    return set;
}

/// 判断主机名是否命中给定域名清单（含其子域）
bool hostInList(const QString &host, const QStringList &list)
{
    const QString h = host.toLower();
    for (const QString &d : list)
    {
        if (h == d || h.endsWith(QLatin1Char('.') + d))
            return true;
    }
    return false;
}

/// 判断整串是否为同一字符的重复（如 aaaaaa / 111111）
bool isRepeatChar(const QString &s)
{
    if (s.size() < 2)
        return false;
    const QChar first = s.at(0);
    for (const QChar &c : s)
    {
        if (c != first)
            return false;
    }
    return true;
}

/// 判断整串是否仅由通配 / 掩码字符（* x 0）组成
bool isOnlyMaskChars(const QString &s)
{
    for (const QChar &c : s)
    {
        const QChar low = c.toLower();
        if (low != QLatin1Char('*') && low != QLatin1Char('x') && low != QLatin1Char('0'))
            return false;
    }
    return true;
}

} // namespace

bool isNoiseHost(const QString &host)
{
    const QString h = host.trimmed().toLower();
    if (h.isEmpty())
        return true;

    // 本机 / 回环地址：指向本地环境，不具分析价值
    if (h == QLatin1String("localhost") || h == QLatin1String("127.0.0.1")
        || h == QLatin1String("0.0.0.0") || h == QLatin1String("::1")
        || h == QLatin1String("[::1]"))
        return true;
    if (h.endsWith(QStringLiteral(".local")) || h.endsWith(QStringLiteral(".localhost")))
        return true;

    // 占位 / 示例域名
    if (hostInList(h, placeholderHosts()))
        return true;

    // 第三方统计 / 公共资源域名及其子域
    if (hostInList(h, thirdPartyHosts()))
        return true;

    return false;
}

bool isNoiseUrl(const QString &url)
{
    const QString u = url.trimmed();
    if (u.isEmpty())
        return true;

    const QString low = u.toLower();

    // 无效 / 非 Web 协议：无法作为可分析的目标地址
    static const QStringList badSchemes = {
        QStringLiteral("javascript:"), QStringLiteral("data:"), QStringLiteral("blob:"),
        QStringLiteral("about:"),      QStringLiteral("mailto:"), QStringLiteral("tel:")
    };
    for (const QString &p : badSchemes)
    {
        if (low.startsWith(p))
            return true;
    }

    const QUrl parsed(u);
    const QString scheme = parsed.scheme().toLower();
    if (!scheme.isEmpty() && scheme != QLatin1String("http") && scheme != QLatin1String("https"))
        return true;

    // 主机名噪声：仅在能解析出主机时判定，避免误伤纯路径 / 参数名等内容
    const QString host = parsed.host();
    if (!host.isEmpty() && isNoiseHost(host))
        return true;

    // 静态资源 / 图标路径：这些资源不可继续分析
    // 注意：.js / .json / .html 等可继续分析的类型不在此列
    const QString path = parsed.path().toLower();
    static const QStringList exts = {
        QStringLiteral(".png"),   QStringLiteral(".jpg"),  QStringLiteral(".jpeg"),
        QStringLiteral(".gif"),   QStringLiteral(".webp"), QStringLiteral(".svg"),
        QStringLiteral(".ico"),   QStringLiteral(".bmp"),  QStringLiteral(".css"),
        QStringLiteral(".woff"),  QStringLiteral(".woff2"), QStringLiteral(".ttf"),
        QStringLiteral(".eot"),   QStringLiteral(".mp4"),  QStringLiteral(".mp3"),
        QStringLiteral(".map")
    };
    for (const QString &e : exts)
    {
        if (path.endsWith(e))
            return true;
    }
    if (path.endsWith(QStringLiteral("/favicon.ico"))
        || path.contains(QStringLiteral("/apple-touch-icon")))
        return true;

    return false;
}

bool isNoiseValue(const QString &value)
{
    QString v = value.trimmed();
    if (v.isEmpty())
        return true;

    // 剥离形如 "名称 = 值" / "名称: 值" 的键前缀，只判定最后一段的值
    const int eq    = int(v.lastIndexOf(QLatin1Char('=')));
    const int colon = int(v.lastIndexOf(QStringLiteral(": ")));
    const int pos   = qMax(eq, colon);
    if (pos >= 0)
        v = v.mid(pos + 1).trimmed();

    if (v.isEmpty())
        return true;

    // 长度过短，缺乏信息量
    if (v.size() < 3)
        return true;

    // 大小写不敏感地命中占位词
    if (placeholderWords().contains(v.toLower()))
        return true;

    // 模板变量 / 环境变量引用：不是真实凭据或数据
    // 形如 ${API_KEY} / {{ token }} / <%= secret %> / process.env.TOKEN /
    // import.meta.env.VITE_KEY / %s / {{$var}} 等
    if (v.contains(QStringLiteral("${")) || v.contains(QStringLiteral("{{"))
        || v.contains(QStringLiteral("<%")) || v.contains(QStringLiteral("%%"))
        || v.contains(QStringLiteral("process.env.")) || v.contains(QStringLiteral("import.meta.env."))
        || v.contains(QStringLiteral("os.environ")) || v.contains(QStringLiteral("getenv("))
        || (v.contains(QLatin1Char('%')) && v.size() <= 8))
        return true;

    // 整串为同一字符的重复，如 aaaaaa / 111111
    if (isRepeatChar(v))
        return true;

    // 整串仅由 *、x、0 组成
    if (isOnlyMaskChars(v))
        return true;

    return false;
}

} // namespace noise
} // namespace src
