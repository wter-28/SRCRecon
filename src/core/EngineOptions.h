#pragma once

#include <QString>
#include <QStringList>

namespace src {

/// 一次信息收集任务的全部参数
struct EngineOptions {
    QString rawTarget;             // 用户原始输入
    QString host;                  // 规范化后的主机名 / IP
    QString baseUrl;               // 规范化后的基础 URL（http(s)://host）
    bool    isIp = false;          // 目标是否为 IP

    bool    demo = false;          // 演示模式（离线内置数据）
    int     threads = 32;          // 并发线程数
    int     timeoutMs = 6000;      // 单次请求超时

    // 模块开关
    bool    doProfile   = true;   // 站点画像体检（HTTP/TLS/DNS/安全头/Cookie/CORS）
    bool    doSubdomain = true;
    bool    doTakeover  = true;   // 子域名接管检测（CNAME → 云服务未认领）
    bool doCdn       = true;   // CDN / WAF 识别与资产聚合
    bool doAsset     = true;
    bool doPort      = true;
    bool doFinger    = true;
    bool    doDir       = true;
    bool    doCrawl     = true;
    bool    doExposure  = true;   // 接口 / 暴露面分析
    bool    doCtf       = false;  // CTF 初步侦查（注释/flag/隐藏字段/源码泄露/敏感文件）
    bool    noiseFilter = true;   // 智能降噪过滤：自动剔除无效 / 第三方噪声
    int     minStrength = 0;      // 最低证据强度：0=全部，1=低及以上，2=中及以上，3=仅高

    // 模块参数
    QString subdomainWordlist;                   // 空 = 使用内置字典
    int     subdomainMax = 5000;                 // 最大解析数量
    QString portSpec = QStringLiteral("common"); // common / 1-1024 / 自定义
    QString dirWordlist;                         // 空 = 使用内置字典
    bool    crawlExternal = false;               // 是否跟随站外链接
    int     crawlMaxPages = 80;
    int     crawlDepth = 2;

    int     maxScanHosts = 200;                  // 端口扫描最多覆盖的独立 IP 数
    int     maxWebTargets = 20;                  // 指纹/目录/爬虫串联的最大 Web 目标数
    int     exposureMaxProbe = 200;              // 暴露面探测的最大请求数

    QString icpApiUrl;  // 可选的 ICP 备案查询接口模板，含 {domain}
};

} // namespace src
