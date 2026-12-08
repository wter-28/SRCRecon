#pragma once

#include <QString>
#include <QStringList>

namespace src {

/// 一次 TLS 握手观测到的信息
struct TlsInfo {
    bool    ok = false;          // 是否完成握手
    QString error;               // 失败原因
    QString protocol;            // 协商到的协议版本，如 TLS 1.3
    QString cipher;              // 加密套件
    QString subject;             // 证书主题（CN）
    QString issuer;              // 颁发者
    QString notBefore;           // 生效时间
    QString notAfter;            // 到期时间
    QString serial;              // 序列号
    int     daysLeft = 0;        // 距到期天数（负数表示已过期）
    bool    expired = false;
    bool    selfSigned = false;  // 自签名（主题 == 颁发者）
    bool    hostMismatch = false;// 证书与域名不匹配
    bool    untrusted = false;   // 链校验未通过（自签 / 中间证书缺失）
    QStringList san;             // 证书覆盖的域名
};

/// TLS / 证书探测：仅做被动握手与证书读取，不发送业务请求
class TlsProbe {
public:
    static TlsInfo probe(const QString &host, int port = 443, int timeoutMs = 6000);
};

} // namespace src
