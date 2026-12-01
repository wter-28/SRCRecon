#pragma once

#include "modules/IReconModule.h"

namespace src {

/// CTF 初步侦查：面向 Web CTF 的快速信息收集。
/// 提取页面 / JS 注释与提示、flag 特征、隐藏字段、响应头，
/// 并探测 CTF 常见敏感文件（源码泄露、备份包、hint、.DS_Store 等），
/// 结果复用「证据强度」分级，可直接按强度过滤。
class CtfModule : public IReconModule
{
public:
    QString id() const override { return QStringLiteral("ctf"); }
    QString displayName() const override { return QStringLiteral("CTF 初步侦查"); }
    void run(ModuleContext &ctx) override;
};

} // namespace src
