#pragma once

#include "modules/IReconModule.h"

namespace src {

/// 子域名接管检测：把每个主机的 CNAME 链与已知「易接管」云服务做匹配，
/// 再抓取页面确认该服务是否仍处于未认领状态（如 GitHub Pages 的 404 提示、
/// S3 的 NoSuchBucket）。命中即意味着攻击者可能抢注该资源并完全控制该子域名。
class TakeoverModule : public IReconModule
{
public:
    QString id() const override { return QStringLiteral("takeover"); }
    QString displayName() const override { return QStringLiteral("子域名接管检测"); }
    void run(ModuleContext &ctx) override;
};

} // namespace src
