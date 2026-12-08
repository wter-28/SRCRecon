#pragma once

#include <QString>

namespace src {

struct EngineOptions;

namespace settings {

/// 从注册表/配置文件中读取上次使用的参数
void load(EngineOptions &opt);
/// 保存参数
void save(const EngineOptions &opt);

QString icpApiUrl();
void setIcpApiUrl(const QString &url);

/// 界面主题：dark / light（默认 dark）
QString uiTheme();
void setUiTheme(const QString &mode);

} // namespace settings
} // namespace src
