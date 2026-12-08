#include "modules/SiteProfileModule.h"

#include <QDateTime>

#include <algorithm>
#include <QMap>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>

#include "core/CdnDetect.h"
#include "core/DnsQuery.h"
#include "core/NetUtil.h"
#include "core/TlsProbe.h"

namespace src {

namespace {

/// 结论排序：高危 / 异常项优先，让「哪里有问题」一眼可见，
/// 而不是按探测顺序把关键项埋在列表中间
void sortBySeverity(SiteCheckList &checks)
{
    auto rankOf = [](const QString &sev) {
        if (sev == QStringLiteral("高"))   return 4;
        if (sev == QStringLiteral("中"))   return 3;
        if (sev == QStringLiteral("低"))   return 2;
        if (sev == QStringLiteral("信息")) return 1;
        return 0;
    };
    std::stable_sort(checks.begin(), checks.end(),
                     [&](const SiteCheck &a, const SiteCheck &b) {
                         return rankOf(a.severity) > rankOf(b.severity);
                     });
}

/// 追加一条检测结论
void add(SiteCheckList &out, const QString &category, const QString &item,
         const QString &value, const QString &verdict, const QString &severity,
         const QString &advice = QString())
{
    SiteCheck c;
    c.category = category;
    c.item     = item;
    c.value    = value.simplified();
    c.verdict  = verdict;
    c.severity = severity;
    c.advice   = advice;
    out << c;
}

QString clip(const QString &s, int n = 220)
{
    QString v = s.simplified();
    if (v.size() > n)
        v = v.left(n) + QStringLiteral("…");
    return v;
}

/// 站点根地址（scheme://host[:port]），用于拼接 robots.txt 等固定路径
QString originOf(const QUrl &u)
{
    QString s = u.scheme() + QStringLiteral("://") + u.host();
    if (u.port() > 0)
        s += QLatin1Char(':') + QString::number(u.port());
    return s;
}

QString firstMatch(const QString &body, const QString &pattern)
{
    const QRegularExpression re(pattern, QRegularExpression::CaseInsensitiveOption
                                             | QRegularExpression::DotMatchesEverythingOption);
    const auto m = re.match(body);
    return m.hasMatch() ? m.captured(1).trimmed() : QString();
}

int penaltyOf(const QString &severity)
{
    if (severity == QStringLiteral("高")) return 12;
    if (severity == QStringLiteral("中")) return 6;
    if (severity == QStringLiteral("低")) return 2;
    return 0;
}

QString gradeOf(int score)
{
    if (score >= 90) return QStringLiteral("A");
    if (score >= 75) return QStringLiteral("B");
    if (score >= 60) return QStringLiteral("C");
    return QStringLiteral("D");
}

/// 安全响应头检查表
struct HeaderRule {
    const char *key;
    const char *item;
    const char *severity;
    const char *advice;
};

const HeaderRule kHeaderRules[] = {
    {"strict-transport-security", "HSTS（强制 HTTPS）", "中",
     "响应头加入 Strict-Transport-Security: max-age=31536000; includeSubDomains"},
    {"content-security-policy", "CSP（内容安全策略）", "中",
     "配置 Content-Security-Policy，限制脚本 / 样式 / 帧来源，降低 XSS 与数据外带风险"},
    {"x-frame-options", "X-Frame-Options（防点击劫持）", "中",
     "设置 X-Frame-Options: SAMEORIGIN，或在 CSP 中使用 frame-ancestors 'self'"},
    {"x-content-type-options", "X-Content-Type-Options", "低",
     "设置 X-Content-Type-Options: nosniff，避免浏览器 MIME 嗅探导致的脚本执行"},
    {"referrer-policy", "Referrer-Policy", "低",
     "设置 Referrer-Policy: strict-origin-when-cross-origin，避免敏感 URL 外泄"},
    {"permissions-policy", "Permissions-Policy", "信息",
     "按需关闭摄像头 / 麦克风 / 定位等浏览器能力"},
    {"cross-origin-opener-policy", "Cross-Origin-Opener-Policy", "信息",
     "设置 same-origin 可隔离跨窗口引用，降低 XS-Leak 风险"},
    {"cross-origin-resource-policy", "Cross-Origin-Resource-Policy", "信息",
     "设置 same-origin / same-site，防止资源被第三方页面跨站读取"},
};

/// 版本泄露类响应头（存在即提示收敛）
const char *kLeakHeaders[] = {"x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                              "x-generator", "x-drupal-cache", "x-runtime"};

/// Cookie 名是否更像会话凭据
bool looksLikeSessionCookie(const QString &name)
{
    const QString n = name.toLower();
    for (const char *k : {"session", "sid", "token", "auth", "jwt", "login", "uid", "user"}) {
        if (n.contains(QLatin1String(k)))
            return true;
    }
    return false;
}

} // namespace

void SiteProfileModule::run(ModuleContext &ctx)
{
    const EngineOptions &o = *ctx.opt;
    SiteCheckList checks;

    if (o.demo) {
        ctx.info(QStringLiteral("演示模式：返回内置站点画像数据"));
        add(checks, QStringLiteral("连通性"), QStringLiteral("入口 URL"),
            QStringLiteral("https://example.com"), QStringLiteral("信息"), QStringLiteral("信息"));
        add(checks, QStringLiteral("连通性"), QStringLiteral("HTTP 状态"),
            QStringLiteral("200 成功"), QStringLiteral("通过"), QStringLiteral("信息"));
        add(checks, QStringLiteral("传输安全"), QStringLiteral("TLS 版本"),
            QStringLiteral("TLS 1.3"), QStringLiteral("通过"), QStringLiteral("信息"));
        add(checks, QStringLiteral("响应头"), QStringLiteral("CSP（内容安全策略）"),
            QStringLiteral("未设置"), QStringLiteral("缺失"), QStringLiteral("中"),
            QStringLiteral("配置 Content-Security-Policy 限制脚本来源"));
        add(checks, QStringLiteral("Cookie"), QStringLiteral("SESSIONID"),
            QStringLiteral("Secure · HttpOnly · SameSite=Lax"), QStringLiteral("通过"),
            QStringLiteral("信息"));
        add(checks, QStringLiteral("DNS"), QStringLiteral("SPF"),
            QStringLiteral("v=spf1 include:_spf.example.com -all"), QStringLiteral("通过"),
            QStringLiteral("信息"));

        sortBySeverity(checks);

        SiteProfile p;
        p.url      = QStringLiteral("https://example.com");
        p.score    = 88;
        p.grade    = gradeOf(p.score);
        p.headline = QStringLiteral("演示数据：整体配置良好，CSP 待补齐");
        p.checks   = checks;
        ctx.progress(1, 1);
        if (ctx.addProfile)
            ctx.addProfile(p);
        return;
    }

    QString base = o.baseUrl;
    if (base.isEmpty())
        base = QStringLiteral("http://") + o.host;

    // ---------- 1. 连通性与重定向 ----------
    ctx.progress(1, 7);
    const HttpResponse res = NetUtil::httpRequest(base, o.timeoutMs);

    if (res.statusCode <= 0) {
        add(checks, QStringLiteral("连通性"), QStringLiteral("入口响应"),
            res.errorString.isEmpty() ? QStringLiteral("无响应") : res.errorString,
            QStringLiteral("异常"), QStringLiteral("高"),
            QStringLiteral("目标不可达：确认域名解析、端口开放与网络连通性"));
        ctx.warn(QStringLiteral("站点不可达：%1").arg(res.errorString));
    } else {
        add(checks, QStringLiteral("连通性"), QStringLiteral("入口 URL"), base,
            QStringLiteral("信息"), QStringLiteral("信息"));
        add(checks, QStringLiteral("连通性"), QStringLiteral("HTTP 状态"),
            QStringLiteral("%1 %2").arg(res.statusCode).arg(statusNote(res.statusCode)),
            res.statusCode >= 500 ? QStringLiteral("异常")
                                  : (res.statusCode >= 400 ? QStringLiteral("提示")
                                                           : QStringLiteral("通过")),
            res.statusCode >= 500 ? QStringLiteral("低") : QStringLiteral("信息"),
            res.statusCode >= 500 ? QStringLiteral("服务端错误：检查应用日志与上游依赖")
                                  : QString());
        const qint64 bodyBytes = res.body.size();
        const QString sizeText = bodyBytes >= 1024
                                     ? QStringLiteral("%1 KB").arg(bodyBytes / 1024.0, 0, 'f', 1)
                                     : QStringLiteral("%1 B").arg(bodyBytes);
        add(checks, QStringLiteral("连通性"), QStringLiteral("响应耗时"),
            QStringLiteral("%1 ms · %2").arg(res.elapsedMs).arg(sizeText),
            QStringLiteral("信息"), QStringLiteral("信息"));
        add(checks, QStringLiteral("连通性"), QStringLiteral("响应类型"),
            res.contentType().isEmpty() ? QStringLiteral("未知") : res.contentType(),
            QStringLiteral("信息"), QStringLiteral("信息"));

        const QString finalUrl = res.finalUrl.isEmpty() ? base : res.finalUrl;
        add(checks, QStringLiteral("连通性"), QStringLiteral("最终地址"), finalUrl,
            QStringLiteral("信息"), QStringLiteral("信息"));
        if (!finalUrl.startsWith(base, Qt::CaseInsensitive)) {
            add(checks, QStringLiteral("连通性"), QStringLiteral("重定向"),
                QStringLiteral("%1 → %2").arg(base, finalUrl), QStringLiteral("提示"),
                QStringLiteral("信息"),
                QStringLiteral("记录跳转链，便于确认真实入口与协议强制策略"));
        }
    }

    QUrl finalParsed(res.finalUrl.isEmpty() ? base : res.finalUrl);
    if (!finalParsed.isValid())
        finalParsed = QUrl(base);

    const bool isHttps = finalParsed.scheme().compare(QStringLiteral("https"),
                                                      Qt::CaseInsensitive) == 0;

    // ---------- 2. TLS / 证书 ----------
    ctx.progress(2, 7);
    const int tlsPort = finalParsed.port() > 0 ? finalParsed.port() : 443;
    const TlsInfo tls = TlsProbe::probe(o.host, tlsPort, o.timeoutMs);

    if (!tls.ok) {
        if (isHttps) {
            add(checks, QStringLiteral("传输安全"), QStringLiteral("TLS 握手"),
                tls.error.isEmpty() ? QStringLiteral("失败") : tls.error,
                QStringLiteral("异常"), QStringLiteral("高"),
                QStringLiteral("HTTPS 入口握手失败：检查证书部署、协议版本与 SNI 配置"));
        } else {
            add(checks, QStringLiteral("传输安全"), QStringLiteral("HTTPS 支持"),
                QStringLiteral("443 端口未建立 TLS 会话"), QStringLiteral("缺失"),
                QStringLiteral("中"),
                QStringLiteral("未启用 HTTPS：全站强制 TLS 并对 HTTP 做 301 跳转"));
        }
    } else {
        const bool weak = tls.protocol.contains(QStringLiteral("1.0"))
                       || tls.protocol.contains(QStringLiteral("1.1"))
                       || tls.protocol.contains(QStringLiteral("SSL"));
        add(checks, QStringLiteral("传输安全"), QStringLiteral("TLS 版本"),
            QStringLiteral("%1 · %2").arg(tls.protocol,
                                          tls.cipher.isEmpty() ? QStringLiteral("未知套件")
                                                               : tls.cipher),
            weak ? QStringLiteral("异常") : QStringLiteral("通过"),
            weak ? QStringLiteral("中") : QStringLiteral("信息"),
            weak ? QStringLiteral("停用 TLS 1.0/1.1，仅保留 TLS 1.2 及以上") : QString());

        add(checks, QStringLiteral("传输安全"), QStringLiteral("证书颁发者"),
            tls.issuer.isEmpty() ? QStringLiteral("未知") : tls.issuer, QStringLiteral("信息"),
            QStringLiteral("信息"));

        const QString validity = QStringLiteral("%1 → %2（剩余 %3 天）")
                                     .arg(tls.notBefore, tls.notAfter)
                                     .arg(tls.daysLeft);
        QString certSev = QStringLiteral("信息");
        QString certVerdict = QStringLiteral("通过");
        if (tls.expired) {
            certSev = QStringLiteral("高");
            certVerdict = QStringLiteral("异常");
        } else if (tls.daysLeft <= 15) {
            certSev = QStringLiteral("中");
            certVerdict = QStringLiteral("提示");
        }
        // 仅在真正临期 / 过期时给建议，避免「通过」的条目也挂着修复提示
        const QString certAdvice =
            tls.expired ? QStringLiteral("证书已过期，浏览器会直接拦截访问")
            : (tls.daysLeft <= 30 ? QStringLiteral("证书临近到期，提前续签避免业务中断")
                                  : QString());
        add(checks, QStringLiteral("传输安全"), QStringLiteral("证书有效期"), validity,
            certVerdict, certSev, certAdvice);

        add(checks, QStringLiteral("传输安全"), QStringLiteral("证书域名匹配"),
            tls.hostMismatch ? QStringLiteral("证书与 %1 不匹配").arg(o.host)
                             : QStringLiteral("匹配 %1").arg(o.host),
            tls.hostMismatch ? QStringLiteral("异常") : QStringLiteral("通过"),
            tls.hostMismatch ? QStringLiteral("高") : QStringLiteral("信息"),
            tls.hostMismatch ? QStringLiteral("重新签发覆盖当前域名的证书（含 SAN）") : QString());

        add(checks, QStringLiteral("传输安全"), QStringLiteral("证书链校验"),
            tls.untrusted ? QStringLiteral("链校验未通过（自签或中间证书缺失）")
                          : QStringLiteral("校验通过"),
            tls.untrusted ? QStringLiteral("提示") : QStringLiteral("通过"),
            tls.untrusted ? QStringLiteral("中") : QStringLiteral("信息"),
            tls.untrusted ? QStringLiteral("补全中间证书；自签证书应仅用于内网测试") : QString());

        if (!tls.san.isEmpty()) {
            add(checks, QStringLiteral("传输安全"), QStringLiteral("证书覆盖域名"),
                QStringLiteral("%1 个：%2").arg(tls.san.size()).arg(clip(tls.san.join(QStringLiteral(", ")))),
                QStringLiteral("信息"), QStringLiteral("信息"),
                QStringLiteral("覆盖的域名往往就是同一套业务的旁站，可继续测绘"));
        }
    }

    // ---------- 3. 安全响应头 ----------
    ctx.progress(3, 7);
    for (const HeaderRule &r : kHeaderRules) {
        const QString key = QString::fromLatin1(r.key);
        const QString val = res.header(key);
        const bool httpsOnly = key == QLatin1String("strict-transport-security");

        if (val.isEmpty()) {
            if (httpsOnly && !isHttps) {
                add(checks, QStringLiteral("响应头"), QString::fromUtf8(r.item),
                    QStringLiteral("未设置（当前为 HTTP）"), QStringLiteral("提示"),
                    QStringLiteral("信息"),
                    QStringLiteral("先启用 HTTPS，再配置 HSTS"));
            } else {
                add(checks, QStringLiteral("响应头"), QString::fromUtf8(r.item),
                    QStringLiteral("未设置"), QStringLiteral("缺失"),
                    QString::fromUtf8(r.severity), QString::fromUtf8(r.advice));
            }
            continue;
        }

        QString verdict = QStringLiteral("通过");
        QString severity = QStringLiteral("信息");
        QString advice;

        if (key == QLatin1String("x-frame-options")
            && !val.contains(QStringLiteral("deny"), Qt::CaseInsensitive)
            && !val.contains(QStringLiteral("sameorigin"), Qt::CaseInsensitive)) {
            verdict  = QStringLiteral("提示");
            severity = QStringLiteral("低");
            advice   = QStringLiteral("取值建议 DENY 或 SAMEORIGIN");
        }
        if (key == QLatin1String("content-security-policy")
            && (val.contains(QStringLiteral("unsafe-inline"), Qt::CaseInsensitive)
                || val.contains(QStringLiteral("unsafe-eval"), Qt::CaseInsensitive))) {
            verdict  = QStringLiteral("提示");
            severity = QStringLiteral("低");
            advice   = QStringLiteral("CSP 含 unsafe-inline / unsafe-eval，XSS 防护被显著削弱");
        }
        if (key == QLatin1String("strict-transport-security")
            && !val.contains(QStringLiteral("max-age"), Qt::CaseInsensitive)) {
            verdict  = QStringLiteral("提示");
            severity = QStringLiteral("低");
            advice   = QStringLiteral("HSTS 缺少 max-age 参数，策略不生效");
        }

        add(checks, QStringLiteral("响应头"), QString::fromUtf8(r.item), clip(val), verdict,
            severity, advice);
    }

    // 版本 / 技术栈泄露
    for (const char *k : kLeakHeaders) {
        const QString key = QString::fromLatin1(k);
        const QString val = res.header(key);
        if (val.isEmpty())
            continue;
        add(checks, QStringLiteral("响应头"), QStringLiteral("版本泄露 · %1").arg(key), clip(val, 120),
            QStringLiteral("提示"), QStringLiteral("低"),
            QStringLiteral("移除或改写该响应头，避免暴露中间件 / 框架版本"));
    }
    if (!res.header(QStringLiteral("server")).isEmpty()) {
        add(checks, QStringLiteral("响应头"), QStringLiteral("Server"),
            clip(res.header(QStringLiteral("server")), 120), QStringLiteral("信息"),
            QStringLiteral("信息"),
            QStringLiteral("含具体版本号时可考虑隐藏，减少针对已知漏洞的自动化扫描命中"));
    }

    // ---------- 4. Cookie 属性 ----------
    ctx.progress(4, 7);
    if (res.setCookies.isEmpty()) {
        add(checks, QStringLiteral("Cookie"), QStringLiteral("Set-Cookie"),
            QStringLiteral("首页未下发 Cookie"), QStringLiteral("信息"),
            QStringLiteral("信息"));
    } else {
        int shown = 0;
        for (const QString &raw : res.setCookies) {
            if (shown++ >= 10)
                break;
            const QString name = raw.section(QLatin1Char('='), 0, 0).trimmed();
            const QString lower = raw.toLower();
            const bool secure   = lower.contains(QStringLiteral("; secure"));
            const bool httpOnly = lower.contains(QStringLiteral("httponly"));
            const bool sameSite = lower.contains(QStringLiteral("samesite"));

            QStringList attrs;
            attrs << (secure ? QStringLiteral("Secure") : QStringLiteral("无 Secure"));
            attrs << (httpOnly ? QStringLiteral("HttpOnly") : QStringLiteral("无 HttpOnly"));
            if (sameSite) {
                const int p = lower.indexOf(QStringLiteral("samesite="));
                attrs << QStringLiteral("SameSite=%1")
                             .arg(raw.mid(p + 9).section(QLatin1Char(';'), 0, 0).trimmed());
            } else {
                attrs << QStringLiteral("无 SameSite");
            }

            const bool sensitive = looksLikeSessionCookie(name);
            QString severity = QStringLiteral("信息");
            QString advice;
            if (!httpOnly && sensitive) {
                severity = QStringLiteral("中");
                advice   = QStringLiteral("会话类 Cookie 缺少 HttpOnly，可被 XSS 直接读取");
            } else if (!secure && isHttps) {
                severity = sensitive ? QStringLiteral("中") : QStringLiteral("低");
                advice   = QStringLiteral("HTTPS 站点应给 Cookie 加 Secure，避免明文回传");
            } else if (!sameSite) {
                severity = QStringLiteral("低");
                advice   = QStringLiteral("补充 SameSite=Lax/Strict，降低 CSRF 风险");
            } else if (!httpOnly) {
                severity = QStringLiteral("低");
                advice   = QStringLiteral("非会话 Cookie 也建议加 HttpOnly");
            }

            add(checks, QStringLiteral("Cookie"), name.isEmpty() ? QStringLiteral("(未命名)")
                                                                 : name,
                attrs.join(QStringLiteral(" · ")),
                severity == QStringLiteral("信息") ? QStringLiteral("通过")
                                                   : QStringLiteral("提示"),
                severity, advice);
        }
    }

    // ---------- 5. DNS 记录 ----------
    ctx.progress(5, 7);
    if (o.isIp) {
        add(checks, QStringLiteral("DNS"), QStringLiteral("记录查询"),
            QStringLiteral("目标为 IP，跳过 DNS 记录枚举"), QStringLiteral("信息"),
            QStringLiteral("信息"));
    } else {
        const QString root = DnsQuery::rootDomain(o.host);

        const QStringList a = DnsQuery::values(o.host, QStringLiteral("A"));
        add(checks, QStringLiteral("DNS"), QStringLiteral("A 记录"),
            a.isEmpty() ? QStringLiteral("无") : a.join(QStringLiteral(", ")),
            a.isEmpty() ? QStringLiteral("异常") : QStringLiteral("信息"),
            a.isEmpty() ? QStringLiteral("中") : QStringLiteral("信息"),
            a.isEmpty() ? QStringLiteral("域名未解析到 IPv4 地址") : QString());

        const QStringList aaaa = DnsQuery::values(o.host, QStringLiteral("AAAA"));
        if (!aaaa.isEmpty()) {
            add(checks, QStringLiteral("DNS"), QStringLiteral("AAAA 记录"),
                aaaa.join(QStringLiteral(", ")), QStringLiteral("信息"), QStringLiteral("信息"));
        }

        // CNAME 链（最多跟随 5 跳）
        QStringList chain;
        QString cur = o.host;
        for (int i = 0; i < 5; ++i) {
            const QStringList c = DnsQuery::values(cur, QStringLiteral("CNAME"));
            if (c.isEmpty())
                break;
            chain << c.first();
            cur = c.first();
        }
        if (!chain.isEmpty()) {
            add(checks, QStringLiteral("DNS"), QStringLiteral("CNAME 链"),
                (QStringList{o.host} + chain).join(QStringLiteral(" → ")), QStringLiteral("信息"),
                QStringLiteral("信息"),
                QStringLiteral("CNAME 指向 CDN / 云厂商域名时，源站通常不在解析结果中"));
        }

        const QStringList ns = DnsQuery::values(o.host, QStringLiteral("NS"));
        if (!ns.isEmpty()) {
            add(checks, QStringLiteral("DNS"), QStringLiteral("NS 服务器"),
                ns.join(QStringLiteral(", ")), QStringLiteral("信息"), QStringLiteral("信息"));
        }

        const QStringList mx = DnsQuery::values(root, QStringLiteral("MX"));
        if (!mx.isEmpty()) {
            // Null MX（exchange 为 "."）表示该域不接收邮件，直接显示原样值会变成孤零零的 "0"
            QStringList top;
            for (const QString &m : mx.mid(0, 3)) {
                const QString exchange = m.section(QLatin1Char(' '), 1).trimmed();
                top << (exchange.isEmpty() || exchange == QLatin1String(".")
                            ? QStringLiteral("Null MX（未启用邮件）")
                            : m);
            }
            add(checks, QStringLiteral("DNS"), QStringLiteral("MX 记录"),
                QStringLiteral("%1 条：%2").arg(mx.size()).arg(top.join(QStringLiteral("; "))),
                QStringLiteral("信息"), QStringLiteral("信息"),
                QStringLiteral("邮件服务商与主站常在同一云账号，可作为资产关联线索"));
        }

        // SPF / DMARC
        const QStringList txt = DnsQuery::values(root, QStringLiteral("TXT"));
        QStringList spf;
        for (const QString &t : txt) {
            if (t.startsWith(QStringLiteral("v=spf1"), Qt::CaseInsensitive))
                spf << t;
        }
        if (spf.isEmpty()) {
            add(checks, QStringLiteral("邮件安全"), QStringLiteral("SPF"),
                QStringLiteral("未配置"), QStringLiteral("缺失"), QStringLiteral("低"),
                QStringLiteral("发布 SPF 记录（v=spf1 ... -all），降低伪造发件风险"));
        } else if (spf.size() > 1) {
            add(checks, QStringLiteral("邮件安全"), QStringLiteral("SPF"),
                QStringLiteral("存在 %1 条 SPF，解析会失败：%2")
                    .arg(spf.size())
                    .arg(clip(spf.join(QStringLiteral(" | ")))),
                QStringLiteral("异常"), QStringLiteral("低"),
                QStringLiteral("合并为单条 SPF 记录，否则收件方按 permerror 处理"));
        } else {
            add(checks, QStringLiteral("邮件安全"), QStringLiteral("SPF"), clip(spf.first()),
                QStringLiteral("通过"), QStringLiteral("信息"));
        }

        const QStringList dmarc = DnsQuery::values(QStringLiteral("_dmarc.") + root,
                                                   QStringLiteral("TXT"));
        QString dmarcRec;
        for (const QString &d : dmarc) {
            if (d.contains(QStringLiteral("v=DMARC1"), Qt::CaseInsensitive)) {
                dmarcRec = d;
                break;
            }
        }
        if (dmarcRec.isEmpty()) {
            add(checks, QStringLiteral("邮件安全"), QStringLiteral("DMARC"),
                QStringLiteral("未配置"), QStringLiteral("缺失"), QStringLiteral("低"),
                QStringLiteral("发布 _dmarc 记录并设置 p=quarantine/reject"));
        } else {
            add(checks, QStringLiteral("邮件安全"), QStringLiteral("DMARC"), clip(dmarcRec),
                QStringLiteral("通过"), QStringLiteral("信息"));
        }

        // 泛解析：随机标签若能解析，说明子域名爆破结果会大量误报
        const QString probeHost = QStringLiteral("src-recon-%1.%2")
                                      .arg(QDateTime::currentMSecsSinceEpoch() % 100000)
                                      .arg(root);
        if (DnsQuery::resolves(probeHost, 2000)) {
            add(checks, QStringLiteral("DNS"), QStringLiteral("泛解析"),
                QStringLiteral("%1 可解析").arg(probeHost), QStringLiteral("提示"),
                QStringLiteral("低"),
                QStringLiteral("存在泛解析，字典爆破的子域名需结合响应内容做二次校验"));
        }
    }

    // ---------- 6. 协议行为 ----------
    ctx.progress(6, 7);
    {
        const HttpResponse opt =
            NetUtil::httpRequest(finalParsed.toString(), o.timeoutMs, QStringLiteral("OPTIONS"));
        const QString allow = opt.header(QStringLiteral("allow"));
        if (allow.isEmpty()) {
            add(checks, QStringLiteral("协议行为"), QStringLiteral("OPTIONS 响应"),
                QStringLiteral("未返回 Allow 头（状态 %1）").arg(opt.statusCode),
                QStringLiteral("信息"), QStringLiteral("信息"));
        } else {
            const QString upper = allow.toUpper();
            const bool danger = upper.contains(QStringLiteral("PUT"))
                             || upper.contains(QStringLiteral("DELETE"))
                             || upper.contains(QStringLiteral("TRACE"));
            add(checks, QStringLiteral("协议行为"), QStringLiteral("允许的 HTTP 方法"), allow,
                danger ? QStringLiteral("提示") : QStringLiteral("通过"),
                danger ? QStringLiteral("中") : QStringLiteral("信息"),
                danger ? QStringLiteral("收缩允许的方法，PUT/DELETE/TRACE 常被用于越权与探测")
                       : QString());
        }

        // CORS：用无效来源测试反射
        const QString evilOrigin = QStringLiteral("https://src-recon.invalid");
        QMap<QString, QString> hdrs;
        hdrs.insert(QStringLiteral("Origin"), evilOrigin);
        const HttpResponse cors = NetUtil::httpRequest(finalParsed.toString(), o.timeoutMs,
                                                       QStringLiteral("GET"), QByteArray(), hdrs);
        const QString acao = cors.header(QStringLiteral("access-control-allow-origin"));
        const QString acac = cors.header(QStringLiteral("access-control-allow-credentials"));
        const bool creds = acac.compare(QStringLiteral("true"), Qt::CaseInsensitive) == 0;

        if (acao.isEmpty()) {
            add(checks, QStringLiteral("协议行为"), QStringLiteral("CORS 策略"),
                QStringLiteral("未开启跨域（无 Access-Control-Allow-Origin）"),
                QStringLiteral("通过"), QStringLiteral("信息"));
        } else if (acao == evilOrigin) {
            add(checks, QStringLiteral("协议行为"), QStringLiteral("CORS 策略"),
                QStringLiteral("任意来源反射%1").arg(creds ? QStringLiteral("，且允许携带凭据")
                                                            : QString()),
                QStringLiteral("异常"),
                creds ? QStringLiteral("高") : QStringLiteral("中"),
                QStringLiteral("使用来源白名单，禁止把请求 Origin 原样回写"));
        } else if (acao == QStringLiteral("*")) {
            add(checks, QStringLiteral("协议行为"), QStringLiteral("CORS 策略"),
                QStringLiteral("通配符 *（%1）")
                    .arg(creds ? QStringLiteral("同时允许凭据，浏览器会拒绝")
                               : QStringLiteral("公开资源可接受")),
                QStringLiteral("提示"), QStringLiteral("低"),
                QStringLiteral("敏感接口应改为白名单，避免资源被任意站点读取"));
        } else {
            add(checks, QStringLiteral("协议行为"), QStringLiteral("CORS 策略"), clip(acao),
                QStringLiteral("通过"), QStringLiteral("信息"));
        }

        // robots.txt / sitemap.xml / security.txt
        const QString origin = originOf(finalParsed);
        const HttpResponse robots =
            NetUtil::httpRequest(origin + QStringLiteral("/robots.txt"), o.timeoutMs);
        if (robots.statusCode == 200 && robots.isHtml()) {
            QStringList disallow;
            const QStringList lines = QString::fromUtf8(robots.body).split(QLatin1Char('\n'));
            for (const QString &line : lines) {
                const QString t = line.trimmed();
                if (t.startsWith(QStringLiteral("Disallow:"), Qt::CaseInsensitive)) {
                    const QString path = t.mid(9).trimmed();
                    if (!path.isEmpty() && !disallow.contains(path))
                        disallow << path;
                }
            }
            add(checks, QStringLiteral("内容画像"), QStringLiteral("robots.txt"),
                disallow.isEmpty()
                    ? QStringLiteral("存在，无 Disallow 条目")
                    : QStringLiteral("%1 条 Disallow：%2")
                          .arg(disallow.size())
                          .arg(clip(disallow.mid(0, 8).join(QStringLiteral(" ")))),
                QStringLiteral("信息"), QStringLiteral("信息"),
                QStringLiteral("robots.txt 常暴露后台 / 接口 / 备份目录的真实路径"));
        } else {
            add(checks, QStringLiteral("内容画像"), QStringLiteral("robots.txt"),
                QStringLiteral("不存在（状态 %1）").arg(robots.statusCode), QStringLiteral("信息"),
                QStringLiteral("信息"));
        }

        const HttpResponse sitemap =
            NetUtil::httpRequest(origin + QStringLiteral("/sitemap.xml"), o.timeoutMs);
        if (sitemap.statusCode == 200 && !sitemap.body.isEmpty()) {
            const int locs = QString::fromUtf8(sitemap.body).count(QStringLiteral("<loc>"));
            add(checks, QStringLiteral("内容画像"), QStringLiteral("sitemap.xml"),
                QStringLiteral("存在，%1 条 URL").arg(locs), QStringLiteral("信息"),
                QStringLiteral("信息"), QStringLiteral("可作为爬虫入口，快速扩展页面清单"));
        }

        const HttpResponse secTxt = NetUtil::httpRequest(
            origin + QStringLiteral("/.well-known/security.txt"), o.timeoutMs);
        if (secTxt.statusCode == 200 && !secTxt.body.isEmpty()) {
            add(checks, QStringLiteral("内容画像"), QStringLiteral("security.txt"),
                QStringLiteral("存在"), QStringLiteral("通过"), QStringLiteral("信息"));
        }
    }

    // ---------- 7. 页面内容与站点栈 ----------
    ctx.progress(7, 7);
    if (!res.body.isEmpty()) {
        const QString body = QString::fromUtf8(res.body.left(512 * 1024));

        const QString title = firstMatch(body, QStringLiteral("<title[^>]*>(.*?)</title>"));
        if (!title.isEmpty())
            add(checks, QStringLiteral("内容画像"), QStringLiteral("页面标题"), clip(title, 120),
                QStringLiteral("信息"), QStringLiteral("信息"));

        const QString generator = firstMatch(
            body, QStringLiteral("<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']+)"));
        if (!generator.isEmpty()) {
            add(checks, QStringLiteral("内容画像"), QStringLiteral("meta generator"),
                clip(generator, 120), QStringLiteral("提示"), QStringLiteral("低"),
                QStringLiteral("移除 generator 标识，避免直接暴露 CMS / 框架与版本"));
        }

        const QString lang = firstMatch(body, QStringLiteral("<html[^>]+lang=[\"']([^\"']+)"));
        const QString viewport =
            firstMatch(body, QStringLiteral("<meta[^>]+name=[\"']viewport[\"'][^>]*content=[\"']([^\"']+)"));
        QStringList meta;
        if (!lang.isEmpty())
            meta << QStringLiteral("lang=%1").arg(lang);
        meta << (viewport.isEmpty() ? QStringLiteral("无 viewport（可能为 PC 端旧站）")
                                    : QStringLiteral("响应式 viewport"));
        add(checks, QStringLiteral("内容画像"), QStringLiteral("文档信息"), meta.join(QStringLiteral(" · ")),
            QStringLiteral("信息"), QStringLiteral("信息"));

        const int forms = body.count(QStringLiteral("<form"), Qt::CaseInsensitive);
        const bool login = body.contains(QStringLiteral("type=\"password\""), Qt::CaseInsensitive)
                        || body.contains(QStringLiteral("type='password'"), Qt::CaseInsensitive);
        if (forms > 0) {
            add(checks, QStringLiteral("内容画像"), QStringLiteral("表单"),
                QStringLiteral("%1 个%2").arg(forms).arg(login ? QStringLiteral("，含密码域（登录入口）")
                                                              : QString()),
                QStringLiteral("信息"), QStringLiteral("信息"),
                login ? QStringLiteral("登录 / 认证入口是越权、爆破与注入的重点测试面") : QString());
        }

        // 外部资源域名：帮助识别第三方依赖与潜在供应链风险
        QSet<QString> extHosts;
        const QRegularExpression re(
            QStringLiteral("(?:src|href)\\s*=\\s*[\"']https?://([^/\"'\\s>]+)"),
            QRegularExpression::CaseInsensitiveOption);
        auto it = re.globalMatch(body.left(256 * 1024));
        int guard = 0;
        while (it.hasNext() && guard++ < 3000) {
            const QString h = it.next().captured(1).toLower();
            if (h.isEmpty() || h.endsWith(o.host, Qt::CaseInsensitive))
                continue;
            extHosts.insert(h);
        }
        if (!extHosts.isEmpty()) {
            QStringList list = extHosts.values();
            list.sort();
            add(checks, QStringLiteral("内容画像"), QStringLiteral("外部资源域名"),
                QStringLiteral("%1 个：%2").arg(list.size())
                    .arg(clip(list.mid(0, 6).join(QStringLiteral(", ")))),
                QStringLiteral("信息"), QStringLiteral("信息"),
                QStringLiteral("第三方脚本可被篡改或读取页面数据，留意供应链风险"));
        }

        // 敏感关键字（仅提示，不替代人工确认）
        QStringList hints;
        if (body.contains(QStringLiteral("api_key"), Qt::CaseInsensitive)
            || body.contains(QStringLiteral("apikey"), Qt::CaseInsensitive))
            hints << QStringLiteral("apiKey");
        if (body.contains(QStringLiteral("token"), Qt::CaseInsensitive))
            hints << QStringLiteral("token");
        if (body.contains(QStringLiteral("debug"), Qt::CaseInsensitive))
            hints << QStringLiteral("debug");
        if (!hints.isEmpty()) {
            add(checks, QStringLiteral("内容画像"), QStringLiteral("敏感关键字"),
                hints.join(QStringLiteral(", ")), QStringLiteral("提示"), QStringLiteral("低"),
                QStringLiteral("页面出现凭据 / 调试相关字样，建议结合 JS 扫描确认是否硬编码"));
        }
    }

    // 站点栈 / CDN / WAF
    {
        const cdn::Verdict cdnv = cdn::detectByHeaders(res);
        const QString waf = cdn::detectWaf(res);
        QStringList stack;
        if (!res.header(QStringLiteral("server")).isEmpty())
            stack << QStringLiteral("Server: %1").arg(res.header(QStringLiteral("server")));
        if (!cdnv.vendor.isEmpty())
            stack << QStringLiteral("%1（%2）").arg(cdnv.vendor, cdnv.category);
        if (!waf.isEmpty())
            stack << QStringLiteral("WAF: %1").arg(waf);
        if (!stack.isEmpty()) {
            add(checks, QStringLiteral("站点栈"), QStringLiteral("服务端与防护"),
                stack.join(QStringLiteral(" · ")), QStringLiteral("信息"),
                QStringLiteral("信息"));
        }
    }

    // ---------- 评分 ----------
    int score = 100;
    int highCount = 0;
    int midCount = 0;
    QStringList topIssues;
    for (const SiteCheck &c : checks) {
        score -= penaltyOf(c.severity);
        if (c.severity == QStringLiteral("高")) {
            ++highCount;
            if (topIssues.size() < 3)
                topIssues << c.item;
        } else if (c.severity == QStringLiteral("中")) {
            ++midCount;
        }
    }
    score = qBound(0, score, 100);

    SiteProfile profile;
    profile.url    = finalParsed.toString();
    profile.score  = score;
    profile.grade  = gradeOf(score);
    profile.checks = checks;

    if (highCount > 0) {
        profile.headline = QStringLiteral("发现 %1 个高危问题：%2")
                               .arg(highCount)
                               .arg(topIssues.join(QStringLiteral("、")));
    } else if (midCount > 0) {
        profile.headline = QStringLiteral("无高危问题，%1 项配置待加固（安全头 / Cookie 等）")
                               .arg(midCount);
    } else {
        profile.headline = QStringLiteral("未发现明显配置缺陷，可继续深入目录与接口层面");
    }

    sortBySeverity(checks);

    add(checks, QStringLiteral("综合"), QStringLiteral("安全配置评分"),
        QStringLiteral("%1 / 100（%2）· %3").arg(score).arg(profile.grade, profile.headline),
        QStringLiteral("信息"), QStringLiteral("信息"));
    profile.checks = checks;

    if (ctx.addProfile)
        ctx.addProfile(profile);

    ctx.ok(QStringLiteral("站点画像完成：评分 %1（%2），共 %3 项检测")
               .arg(score)
               .arg(profile.grade)
               .arg(checks.size()));
}

} // namespace src
