#pragma once

#include <QString>
#include <QStringList>
#include <QVector>

namespace src {

/// 一条 DNS 记录
struct DnsAnswer {
    QString type;   // A / AAAA / CNAME / MX / NS / TXT
    QString value;  // 记录值（MX 形如 "10 mail.example.com"）
    int     ttl = 0;
};

/// 轻量 DNS 客户端：直接构造 UDP 查询报文并解析应答，
/// 不依赖 nslookup / dig 等外部工具，因此跨平台且输出可预期。
/// 支持 A / AAAA / CNAME / MX / NS / TXT 六类记录，自动处理名称压缩指针，
/// 应答被截断时自动改用 TCP 重试（TXT 记录常超过 512 字节）。
class DnsQuery {
public:
    /// 查询指定域名与类型的记录；无结果或失败时返回空列表
    static QVector<DnsAnswer> query(const QString &name, const QString &type,
                                    int timeoutMs = 3000, QString *error = nullptr);

    /// 只取记录值（去重）
    static QStringList values(const QString &name, const QString &type, int timeoutMs = 3000);

    /// 是否存在任意 A / AAAA 记录（用于泛解析判定与连通性预检）
    static bool resolves(const QString &name, int timeoutMs = 3000);

    /// 去除泛解析前缀（*.example.com -> example.com），返回可查询的根域名
    static QString rootDomain(const QString &host);
};

} // namespace src
