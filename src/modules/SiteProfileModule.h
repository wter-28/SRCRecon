#pragma once

#include "modules/IReconModule.h"

namespace src {

/// 站点画像体检：面向「拿到一个域名 / URL 之后该看什么」的完整初查。
/// 覆盖连通性与重定向、TLS 与证书、安全响应头、Cookie 属性、DNS 记录
/// （A/AAAA/CNAME/MX/NS/TXT、SPF/DMARC、泛解析）、协议行为（OPTIONS、CORS、
/// robots/sitemap/security.txt）与页面内容画像，最终给出 0-100 安全配置评分。
class SiteProfileModule : public IReconModule
{
public:
    QString id() const override { return QStringLiteral("profile"); }
    QString displayName() const override { return QStringLiteral("站点画像体检"); }
    void run(ModuleContext &ctx) override;
};

} // namespace src
