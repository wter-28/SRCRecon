#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>

namespace src {
namespace jsx {

/// 一条带证据强度的发现。strength 取值：高 / 中 / 低 / 信息；confidence 为 0-100 的置信度
struct Finding {
    QString text;       // 展示文本，如 "JWT = eyJ..." / "https://x.com/api/user"
    QString strength;   // 证据强度：高 / 中 / 低 / 信息
    int     confidence; // 置信度 0-100
    Finding() : confidence(0) {}
    Finding(const QString &t, const QString &s, int c) : text(t), strength(s), confidence(c) {}
};

/// 从 JS / HTML 正文中提取 API 接口路径与绝对地址（相较普通链接更聚焦接口）
/// baseUrl 用于把相对路径补全为绝对地址
QStringList extractEndpoints(const QByteArray &body, const QString &baseUrl);

/// 从 JS / HTML 正文中提取疑似凭据、密钥、令牌等敏感信息（截断展示）
QStringList extractSecrets(const QByteArray &body);

/// 从 JS / HTML 正文中提取 SourceMap 引用地址（sourceMappingURL 与 *.js.map）
/// 命中即意味着前端源码存在泄露风险
QStringList extractSourceMaps(const QByteArray &body, const QString &baseUrl);

/// 从 JS / HTML 正文中提取信息泄露线索（邮箱 / 手机号 / 内网 IP / 子域名）
/// 返回值已自带中文类别前缀，例如“邮箱: a@b.com”
QStringList extractInfoLeaks(const QByteArray &body, const QString &baseUrl);

/// 从 JS / HTML 正文中提取接口查询参数名（来自 URL 查询串与请求参数对象）
QStringList extractParamNames(const QByteArray &body);

// ---- 带证据强度的分级提取（供 UI 展示强度 / 降噪过滤使用）----

/// 敏感信息（凭据 / 令牌 / 密钥 / 连接串），按令牌可信度分级
QVector<Finding> extractSecretsGraded(const QByteArray &body);

/// SourceMap 引用地址（源码泄露线索，强度：中）
QVector<Finding> extractSourceMapsGraded(const QByteArray &body, const QString &baseUrl);

/// 信息泄露线索（邮箱 / 手机号 / 内网 IP / 子域名等，按类型分级）
QVector<Finding> extractInfoLeaksGraded(const QByteArray &body, const QString &baseUrl);

/// 接口路径（强度：中，JS 静态路径需人工复核）
QVector<Finding> extractEndpointsGraded(const QByteArray &body, const QString &baseUrl);

/// 把强度标签映射为置信度中值，便于排序 / 过滤
int confidenceOf(const QString &strength);

/// 把强度标签映射为等级：信息=0，低=1，中=2，高=3（用于最低强度阈值过滤）
int strengthLevel(const QString &strength);

} // namespace jsx
} // namespace src
