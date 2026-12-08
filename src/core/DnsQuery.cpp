#include "core/DnsQuery.h"

#include <QHostAddress>
#include <QRandomGenerator>
#include <QSet>
#include <QTcpSocket>
#include <QUdpSocket>

namespace src {

namespace {

constexpr int kDnsPort = 53;

/// 依次尝试的公共递归解析服务器（国内优先，国外兜底）
const char *kResolvers[] = {"223.5.5.5", "119.29.29.29", "8.8.8.8"};

quint16 be16(const QByteArray &d, int pos)
{
    if (pos < 0 || pos + 2 > d.size())
        return 0;
    return quint16(quint8(d.at(pos)) << 8 | quint8(d.at(pos + 1)));
}

quint32 be32(const QByteArray &d, int pos)
{
    if (pos < 0 || pos + 4 > d.size())
        return 0;
    return quint32(quint8(d.at(pos))) << 24 | quint32(quint8(d.at(pos + 1))) << 16
         | quint32(quint8(d.at(pos + 2))) << 8 | quint32(quint8(d.at(pos + 3)));
}

quint16 typeCode(const QString &type)
{
    const QString t = type.toUpper();
    if (t == QLatin1String("A"))     return 1;
    if (t == QLatin1String("NS"))    return 2;
    if (t == QLatin1String("CNAME")) return 5;
    if (t == QLatin1String("MX"))    return 15;
    if (t == QLatin1String("TXT"))   return 16;
    if (t == QLatin1String("AAAA"))  return 28;
    return 1;
}

/// 构造查询报文（QDCOUNT=1，RD=1）
QByteArray buildQuery(const QString &name, quint16 qtype, quint16 id)
{
    QByteArray q;
    q.reserve(64 + name.size());
    q.append(char(id >> 8));
    q.append(char(id & 0xFF));
    q.append(char(0x01));  // flags 高字节：RD=1
    q.append(char(0x00));
    q.append(QByteArray::fromHex("0001000000000000"));  // QD=1 AN=0 NS=0 AR=0

    const QStringList labels = name.split(QLatin1Char('.'), Qt::SkipEmptyParts);
    for (const QString &label : labels) {
        const QByteArray raw = label.toUtf8();
        if (raw.isEmpty() || raw.size() > 63)
            continue;
        q.append(char(raw.size()));
        q.append(raw);
    }
    q.append(char(0));  // 名称结束
    q.append(char(qtype >> 8));
    q.append(char(qtype & 0xFF));
    q.append(QByteArray::fromHex("0001"));  // QCLASS=IN
    return q;
}

/// 跳过压缩或非压缩的名称
bool skipName(const QByteArray &d, int &pos)
{
    while (pos >= 0 && pos < d.size()) {
        const quint8 len = quint8(d.at(pos));
        if (len == 0) {
            ++pos;
            return true;
        }
        if ((len & 0xC0) == 0xC0) {
            pos += 2;
            return true;
        }
        pos += 1 + len;
    }
    return false;
}

/// 读取（可能带压缩指针的）名称
bool readName(const QByteArray &d, int &pos, QString &out)
{
    QStringList parts;
    int  p     = pos;
    int  jumps = 0;
    bool jumped = false;

    while (p >= 0 && p < d.size()) {
        const quint8 len = quint8(d.at(p));
        if (len == 0) {
            if (!jumped)
                pos = p + 1;
            break;
        }
        if ((len & 0xC0) == 0xC0) {
            if (p + 1 >= d.size())
                return false;
            const int ptr = ((len & 0x3F) << 8) | quint8(d.at(p + 1));
            if (!jumped)
                pos = p + 2;
            jumped = true;
            if (++jumps > 10)
                return false;
            p = ptr;
            continue;
        }
        if (p + 1 + len > d.size())
            return false;
        parts << QString::fromUtf8(d.mid(p + 1, len));
        p += 1 + len;
    }

    out = parts.join(QLatin1Char('.'));
    return true;
}

QString ipv4Text(const QByteArray &d, int pos)
{
    return QStringLiteral("%1.%2.%3.%4")
        .arg(quint8(d.at(pos)))
        .arg(quint8(d.at(pos + 1)))
        .arg(quint8(d.at(pos + 2)))
        .arg(quint8(d.at(pos + 3)));
}

/// 解析应答报文中的 ANSWER 段
QVector<DnsAnswer> parseAnswers(const QByteArray &d)
{
    QVector<DnsAnswer> out;
    if (d.size() < 12)
        return out;

    const int qd = be16(d, 4);
    const int an = be16(d, 6);

    int pos = 12;
    for (int i = 0; i < qd; ++i) {
        if (!skipName(d, pos))
            return out;
        pos += 4;  // QTYPE + QCLASS
    }

    for (int i = 0; i < an; ++i) {
        QString name;
        if (!readName(d, pos, name))
            break;
        if (pos + 10 > d.size())
            break;

        const int    type   = be16(d, pos);
        const int    ttl    = int(be32(d, pos + 4));
        const int    rdlen  = be16(d, pos + 8);
        const int    rstart = pos + 10;
        pos = rstart + rdlen;
        if (rdlen <= 0 || rstart + rdlen > d.size())
            break;

        DnsAnswer a;
        a.ttl = ttl;

        switch (type) {
        case 1:  // A
            if (rdlen == 4) {
                a.type  = QStringLiteral("A");
                a.value = ipv4Text(d, rstart);
                out << a;
            }
            break;
        case 28: {  // AAAA
            if (rdlen == 16) {
                QHostAddress v6;
                v6.setAddress(reinterpret_cast<const quint8 *>(d.constData() + rstart));
                a.type  = QStringLiteral("AAAA");
                a.value = v6.toString();
                out << a;
            }
            break;
        }
        case 5: {  // CNAME
            int p = rstart;
            QString target;
            if (readName(d, p, target)) {
                a.type  = QStringLiteral("CNAME");
                a.value = target;
                out << a;
            }
            break;
        }
        case 2: {  // NS
            int p = rstart;
            QString target;
            if (readName(d, p, target)) {
                a.type  = QStringLiteral("NS");
                a.value = target;
                out << a;
            }
            break;
        }
        case 15: {  // MX
            int p = rstart + 2;
            QString target;
            if (readName(d, p, target)) {
                a.type  = QStringLiteral("MX");
                a.value = QStringLiteral("%1 %2").arg(be16(d, rstart)).arg(target);
                out << a;
            }
            break;
        }
        case 16: {  // TXT
            QString text;
            int p = rstart;
            while (p < rstart + rdlen) {
                const int len = quint8(d.at(p));
                if (p + 1 + len > rstart + rdlen)
                    break;
                text += QString::fromUtf8(d.mid(p + 1, len));
                p += 1 + len;
            }
            if (!text.isEmpty()) {
                a.type  = QStringLiteral("TXT");
                a.value = text;
                out << a;
            }
            break;
        }
        default:
            break;
        }
    }
    return out;
}

/// UDP 查询；返回空表示超时 / 无应答
QByteArray udpExchange(const QString &server, const QByteArray &query, quint16 id, int timeoutMs)
{
    QUdpSocket sock;
    sock.writeDatagram(query, QHostAddress(server), kDnsPort);

    QByteArray buf(2048, Qt::Uninitialized);
    constexpr int kDeadline = 1000;  // 内层等待粒度，便于多次尝试
    int waited = 0;
    while (waited < timeoutMs) {
        if (!sock.waitForReadyRead(qMin(kDeadline, timeoutMs - waited)))
            break;
        while (sock.hasPendingDatagrams()) {
            const qint64 n = sock.readDatagram(buf.data(), buf.size());
            if (n < 12)
                continue;
            if (be16(buf, 0) != id)
                continue;
            return buf.left(int(n));
        }
        waited += kDeadline;
    }
    return QByteArray();
}

/// TCP 查询（应答被截断时的兜底）
QByteArray tcpExchange(const QString &server, const QByteArray &query, quint16 id, int timeoutMs)
{
    QTcpSocket sock;
    sock.connectToHost(server, kDnsPort);
    if (!sock.waitForConnected(timeoutMs))
        return QByteArray();

    QByteArray framed;
    framed.append(char((query.size() >> 8) & 0xFF));
    framed.append(char(query.size() & 0xFF));
    framed.append(query);
    sock.write(framed);
    if (!sock.waitForBytesWritten(timeoutMs)) {
        sock.abort();
        return QByteArray();
    }

    QByteArray data;
    while (sock.state() == QAbstractSocket::ConnectedState) {
        if (!sock.waitForReadyRead(timeoutMs))
            break;
        data += sock.readAll();
        if (data.size() >= 2) {
            const int need = 2 + (quint16(quint8(data.at(0)) << 8 | quint8(data.at(1))));
            if (data.size() >= need)
                break;
        }
    }
    sock.abort();

    if (data.size() < 2)
        return QByteArray();
    const int len = quint16(quint8(data.at(0)) << 8 | quint8(data.at(1)));
    const QByteArray body = data.mid(2, len);
    if (body.size() < 12 || be16(body, 0) != id)
        return QByteArray();
    return body;
}

} // namespace

QVector<DnsAnswer> DnsQuery::query(const QString &name, const QString &type, int timeoutMs,
                                  QString *error)
{
    QVector<DnsAnswer> out;
    const QString host = name.trimmed();
    if (host.isEmpty()) {
        if (error) *error = QStringLiteral("域名称为空");
        return out;
    }

    const quint16 qtype = typeCode(type);
    const quint16 id    = quint16(QRandomGenerator::global()->bounded(1, 65535));
    const QByteArray pkt = buildQuery(host, qtype, id);

    for (const char *server : kResolvers) {
        QByteArray resp = udpExchange(QString::fromLatin1(server), pkt, id, timeoutMs);
        if (resp.isEmpty())
            continue;

        // 标志位 bit 9 = TC（truncated），改用 TCP 重新查询
        if (resp.size() >= 4 && (quint8(resp.at(2)) & 0x02))
            resp = tcpExchange(QString::fromLatin1(server), pkt, id, timeoutMs);
        if (resp.isEmpty())
            continue;

        out = parseAnswers(resp);
        return out;
    }

    if (error) *error = QStringLiteral("DNS 查询无应答");
    return out;
}

QStringList DnsQuery::values(const QString &name, const QString &type, int timeoutMs)
{
    QStringList out;
    const auto answers = query(name, type, timeoutMs);
    for (const DnsAnswer &a : answers) {
        if (!a.value.isEmpty() && !out.contains(a.value))
            out << a.value;
    }
    return out;
}

bool DnsQuery::resolves(const QString &name, int timeoutMs)
{
    if (!query(name, QStringLiteral("A"), timeoutMs).isEmpty())
        return true;
    return !query(name, QStringLiteral("AAAA"), timeoutMs).isEmpty();
}

QString DnsQuery::rootDomain(const QString &host)
{
    static const QSet<QString> twoPartTld = {
        QStringLiteral("com.cn"), QStringLiteral("net.cn"), QStringLiteral("org.cn"),
        QStringLiteral("gov.cn"), QStringLiteral("edu.cn"), QStringLiteral("co.uk"),
        QStringLiteral("org.uk"), QStringLiteral("co.jp"), QStringLiteral("com.hk"),
        QStringLiteral("com.tw"), QStringLiteral("com.au"), QStringLiteral("co.kr"),
    };

    const QString h = host.trimmed().toLower();
    if (h.isEmpty())
        return h;

    QStringList parts = h.split(QLatin1Char('.'), Qt::SkipEmptyParts);
    if (parts.size() <= 2)
        return h;

    const QString lastTwo = parts.mid(parts.size() - 2).join(QLatin1Char('.'));
    if (twoPartTld.contains(lastTwo) && parts.size() >= 3)
        return parts.mid(parts.size() - 3).join(QLatin1Char('.'));
    return lastTwo;
}

} // namespace src
