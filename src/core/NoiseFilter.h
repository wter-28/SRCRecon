#pragma once

#include <QString>

namespace src {
namespace noise {

/// 判断链接 / URL 是否为噪声（第三方公共资源、占位域名、静态资源、无效协议等）
bool isNoiseUrl(const QString &url);

/// 判断主机名是否为噪声（本机地址、占位/示例域名、常见第三方统计域名等）
bool isNoiseHost(const QString &host);

/// 判断提取到的值（如敏感信息条目 "token = undefined"）是否为无意义噪声
bool isNoiseValue(const QString &value);

} // namespace noise
} // namespace src
