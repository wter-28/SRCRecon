#include "core/TlsProbe.h"

#include <QDateTime>
#include <QHostAddress>
#include <QSslCertificate>
#include <QSslCipher>
#include <QSslConfiguration>
#include <QSslError>
#include <QSslSocket>

namespace src {

namespace {

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QString protocolName(QSsl::SslProtocol p)
{
    switch (p) {
    case QSsl::TlsV1_3:  return QStringLiteral("TLS 1.3");
    case QSsl::TlsV1_2:  return QStringLiteral("TLS 1.2");
    case QSsl::TlsV1_1:  return QStringLiteral("TLS 1.1");
    case QSsl::TlsV1_0:  return QStringLiteral("TLS 1.0");
    default:             return QStringLiteral("未知");
    }
}
QT_WARNING_POP

/// 通配符匹配：*.example.com 可匹配 a.example.com
bool wildcardMatch(const QString &pattern, const QString &host)
{
    if (pattern.isEmpty() || host.isEmpty())
        return false;
    if (pattern.compare(host, Qt::CaseInsensitive) == 0)
        return true;
    if (pattern.startsWith(QStringLiteral("*."))) {
        const QString suffix = pattern.mid(1);  // ".example.com"
        return host.endsWith(suffix, Qt::CaseInsensitive)
            && host.size() > suffix.size();
    }
    return false;
}

} // namespace

TlsInfo TlsProbe::probe(const QString &host, int port, int timeoutMs)
{
    TlsInfo info;
    if (host.isEmpty())
        return info;

    QSslSocket sock;
    QStringList errors;

    // 自签 / 链不完整时仍继续握手，以便读取证书细节并据此给出结论
    QObject::connect(&sock, QOverload<const QList<QSslError> &>::of(&QSslSocket::sslErrors),
                     &sock, [&](const QList<QSslError> &errs) {
                         for (const QSslError &e : errs)
                             errors << e.errorString();
                         sock.ignoreSslErrors();
                     });

    sock.connectToHostEncrypted(host, static_cast<quint16>(port));
    if (!sock.waitForEncrypted(timeoutMs)) {
        info.error = sock.errorString().isEmpty() ? QStringLiteral("TLS 握手失败")
                                                  : sock.errorString();
        sock.abort();
        return info;
    }

    info.ok = true;
    info.protocol = protocolName(sock.sessionProtocol());

    const QSslCipher cipher = sock.sessionCipher();
    if (!cipher.isNull()) {
        // usedBits() 才是有效密钥位数；encryptionMethod() 只给出算法名（AES / CHACHA20）
        info.cipher = cipher.usedBits() > 0
                          ? QStringLiteral("%1 · %2 位").arg(cipher.name()).arg(cipher.usedBits())
                          : cipher.name();
    }

    const QSslCertificate cert = sock.peerCertificate();
    if (!cert.isNull()) {
        info.subject = cert.subjectInfo(QSslCertificate::CommonName).join(QStringLiteral(", "));
        const QStringList org = cert.issuerInfo(QSslCertificate::Organization);
        const QStringList cn  = cert.issuerInfo(QSslCertificate::CommonName);
        info.issuer = org.isEmpty() ? cn.join(QStringLiteral(", "))
                                    : (cn.isEmpty() ? org.join(QStringLiteral(", "))
                                                    : QStringLiteral("%1 (%2)")
                                                          .arg(org.join(QStringLiteral(", ")),
                                                               cn.join(QStringLiteral(", "))));
        info.notBefore  = cert.effectiveDate().toLocalTime().toString(QStringLiteral("yyyy-MM-dd"));
        info.notAfter   = cert.expiryDate().toLocalTime().toString(QStringLiteral("yyyy-MM-dd"));
        info.serial     = cert.serialNumber();
        info.daysLeft   = int(QDateTime::currentDateTime().daysTo(cert.expiryDate()));
        info.expired    = cert.expiryDate() < QDateTime::currentDateTime();
        info.selfSigned = !cert.subjectInfo(QSslCertificate::CommonName).isEmpty()
                       && cert.subjectInfo(QSslCertificate::CommonName)
                          == cert.issuerInfo(QSslCertificate::CommonName);

        const auto sans = cert.subjectAlternativeNames();
        for (auto it = sans.constBegin(); it != sans.constEnd(); ++it) {
            if (it.key() != QSsl::DnsEntry)
                continue;
            const QString v = it.value();
            if (!v.isEmpty() && !info.san.contains(v))
                info.san << v;
        }

        // 域名匹配判定：SAN 优先，无 SAN 时回退到 CN
        bool matched = false;
        for (const QString &s : info.san) {
            if (wildcardMatch(s, host)) {
                matched = true;
                break;
            }
        }
        if (!matched && info.san.isEmpty()) {
            for (const QString &cn2 : cert.subjectInfo(QSslCertificate::CommonName)) {
                if (wildcardMatch(cn2, host)) {
                    matched = true;
                    break;
                }
            }
        }
        info.hostMismatch = !matched;
    }

    for (const QString &e : errors) {
        const QString lower = e.toLower();
        if (lower.contains(QStringLiteral("hostname")) || lower.contains(QStringLiteral("host name")))
            info.hostMismatch = true;
        if (lower.contains(QStringLiteral("self signed")) || lower.contains(QStringLiteral("self-signed")))
            info.selfSigned = true;
        if (lower.contains(QStringLiteral("expired")))
            info.expired = true;
    }
    info.untrusted = !errors.isEmpty();

    sock.abort();
    return info;
}

} // namespace src
