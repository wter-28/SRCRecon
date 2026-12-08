#pragma once

#include <QFile>
#include <QHash>
#include <QStringList>
#include <QTextStream>
#include <QUrl>
#include <QVector>

#include <QStringConverter>

/// 内置字典与常见端口表。用户可在界面中指定外部字典文件覆盖。
namespace src {
namespace words {

/// 常见子域名字典
inline const QStringList &subdomains()
{
    static const QStringList w = {
        QStringLiteral("www"), QStringLiteral("mail"), QStringLiteral("webmail"),
        QStringLiteral("smtp"), QStringLiteral("pop"), QStringLiteral("pop3"),
        QStringLiteral("imap"), QStringLiteral("mx"), QStringLiteral("ns1"),
        QStringLiteral("ns2"), QStringLiteral("ns3"), QStringLiteral("dns"),
        QStringLiteral("dns1"), QStringLiteral("dns2"), QStringLiteral("ftp"),
        QStringLiteral("sftp"), QStringLiteral("ssh"), QStringLiteral("vpn"),
        QStringLiteral("remote"), QStringLiteral("portal"), QStringLiteral("oa"),
        QStringLiteral("crm"), QStringLiteral("erp"), QStringLiteral("hr"),
        QStringLiteral("mail2"), QStringLiteral("web"), QStringLiteral("api"),
        QStringLiteral("apis"), QStringLiteral("open"), QStringLiteral("openapi"),
        QStringLiteral("gateway"), QStringLiteral("gw"), QStringLiteral("auth"),
        QStringLiteral("sso"), QStringLiteral("login"), QStringLiteral("oauth"),
        QStringLiteral("id"), QStringLiteral("account"), QStringLiteral("user"),
        QStringLiteral("admin"), QStringLiteral("manage"), QStringLiteral("manager"),
        QStringLiteral("console"), QStringLiteral("dashboard"), QStringLiteral("panel"),
        QStringLiteral("cpanel"), QStringLiteral("sys"), QStringLiteral("system"),
        QStringLiteral("ops"), QStringLiteral("monitor"), QStringLiteral("status"),
        QStringLiteral("grafana"), QStringLiteral("kibana"), QStringLiteral("zabbix"),
        QStringLiteral("nagios"), QStringLiteral("prometheus"), QStringLiteral("alert"),
        QStringLiteral("log"), QStringLiteral("logs"), QStringLiteral("elk"),
        QStringLiteral("git"), QStringLiteral("gitlab"), QStringLiteral("github"),
        QStringLiteral("gitea"), QStringLiteral("svn"), QStringLiteral("jenkins"),
        QStringLiteral("ci"), QStringLiteral("cd"), QStringLiteral("build"),
        QStringLiteral("repo"), QStringLiteral("nexus"), QStringLiteral("harbor"),
        QStringLiteral("registry"), QStringLiteral("docker"), QStringLiteral("k8s"),
        QStringLiteral("kube"), QStringLiteral("rancher"), QStringLiteral("consul"),
        QStringLiteral("etcd"), QStringLiteral("zookeeper"), QStringLiteral("mq"),
        QStringLiteral("rabbitmq"), QStringLiteral("kafka"), QStringLiteral("redis"),
        QStringLiteral("mysql"), QStringLiteral("db"), QStringLiteral("database"),
        QStringLiteral("oracle"), QStringLiteral("mssql"), QStringLiteral("pg"),
        QStringLiteral("postgres"), QStringLiteral("mongo"), QStringLiteral("es"),
        QStringLiteral("search"), QStringLiteral("solr"), QStringLiteral("elastic"),
        QStringLiteral("cache"), QStringLiteral("memcache"), QStringLiteral("session"),
        QStringLiteral("ftp2"), QStringLiteral("files"), QStringLiteral("file"),
        QStringLiteral("fs"), QStringLiteral("nas"), QStringLiteral("backup"),
        QStringLiteral("bak"), QStringLiteral("archive"), QStringLiteral("data"),
        QStringLiteral("download"), QStringLiteral("downloads"), QStringLiteral("up"),
        QStringLiteral("upload"), QStringLiteral("uploads"), QStringLiteral("static"),
        QStringLiteral("assets"), QStringLiteral("img"), QStringLiteral("images"),
        QStringLiteral("image"), QStringLiteral("cdn"), QStringLiteral("res"),
        QStringLiteral("resource"), QStringLiteral("media"), QStringLiteral("video"),
        QStringLiteral("videoapi"), QStringLiteral("live"), QStringLiteral("stream"),
        QStringLiteral("push"), QStringLiteral("msg"), QStringLiteral("message"),
        QStringLiteral("im"), QStringLiteral("chat"), QStringLiteral("help"),
        QStringLiteral("support"), QStringLiteral("service"), QStringLiteral("kf"),
        QStringLiteral("customer"), QStringLiteral("cms"), QStringLiteral("blog"),
        QStringLiteral("news"), QStringLiteral("wiki"), QStringLiteral("doc"),
        QStringLiteral("docs"), QStringLiteral("dev"), QStringLiteral("developer"),
        QStringLiteral("staging"), QStringLiteral("stage"), QStringLiteral("test"),
        QStringLiteral("testing"), QStringLiteral("uat"), QStringLiteral("pre"),
        QStringLiteral("preprod"), QStringLiteral("demo"), QStringLiteral("sandbox"),
        QStringLiteral("beta"), QStringLiteral("alpha"), QStringLiteral("release"),
        QStringLiteral("old"), QStringLiteral("new"), QStringLiteral("vpn2"),
        QStringLiteral("proxy"), QStringLiteral("gate"), QStringLiteral("firewall"),
        QStringLiteral("fw"), QStringLiteral("router"), QStringLiteral("switch"),
        QStringLiteral("idc"), QStringLiteral("host"), QStringLiteral("server"),
        QStringLiteral("srv"), QStringLiteral("node"), QStringLiteral("node1"),
        QStringLiteral("node2"), QStringLiteral("app"), QStringLiteral("apps"),
        QStringLiteral("m"), QStringLiteral("mobile"), QStringLiteral("wap"),
        QStringLiteral("h5"), QStringLiteral("web2"), QStringLiteral("pay"),
        QStringLiteral("payment"), QStringLiteral("cashier"), QStringLiteral("order"),
        QStringLiteral("shop"), QStringLiteral("mall"), QStringLiteral("store"),
        QStringLiteral("market"), QStringLiteral("trade"), QStringLiteral("finance"),
        QStringLiteral("bank"), QStringLiteral("fund"), QStringLiteral("report"),
        QStringLiteral("bi"), QStringLiteral("dw"), QStringLiteral("etl"),
        QStringLiteral("insight"), QStringLiteral("analysis"), QStringLiteral("scm"),
        QStringLiteral("wms"), QStringLiteral("tms"), QStringLiteral("mes"),
        QStringLiteral("plm"), QStringLiteral("pdm"), QStringLiteral("bpm"),
        QStringLiteral("flow"), QStringLiteral("workflow"), QStringLiteral("form"),
        QStringLiteral("report2"), QStringLiteral("sms"), QStringLiteral("email"),
        QStringLiteral("mailer"), QStringLiteral("newsletter"), QStringLiteral("stats"),
        QStringLiteral("stat"), QStringLiteral("analytics"), QStringLiteral("track"),
        QStringLiteral("tracking"), QStringLiteral("ads"), QStringLiteral("ad"),
        QStringLiteral("seo"), QStringLiteral("sem"), QStringLiteral("dm"),
        QStringLiteral("member"), QStringLiteral("vip"), QStringLiteral("agent"),
        QStringLiteral("partner"), QStringLiteral("supplier"), QStringLiteral("vendor"),
        QStringLiteral("third"), QStringLiteral("thirdparty"), QStringLiteral("extranet"),
        QStringLiteral("intranet"), QStringLiteral("internal"), QStringLiteral("office"),
        QStringLiteral("meeting"), QStringLiteral("vc"), QStringLiteral("conference"),
        QStringLiteral("edu"), QStringLiteral("learn"), QStringLiteral("study"),
        QStringLiteral("train"), QStringLiteral("exam"), QStringLiteral("lms"),
        QStringLiteral("mt"), QStringLiteral("mta"), QStringLiteral("relay"),
        QStringLiteral("mx1"), QStringLiteral("mx2"), QStringLiteral("bbs"),
        QStringLiteral("forum"), QStringLiteral("community"), QStringLiteral("club"),
        QStringLiteral("game"), QStringLiteral("games"), QStringLiteral("open2"),
        QStringLiteral("idp"), QStringLiteral("cas"), QStringLiteral("ldap"),
        QStringLiteral("ad"), QStringLiteral("dc"), QStringLiteral("dc1"),
        QStringLiteral("dc2"), QStringLiteral("share"), QStringLiteral("sharepoint"),
        QStringLiteral("exchange"), QStringLiteral("owa"), QStringLiteral("lync"),
        QStringLiteral("skype"), QStringLiteral("meet"), QStringLiteral("zoom"),
        QStringLiteral("teams"), QStringLiteral("drive"), QStringLiteral("cloud"),
        QStringLiteral("pan"), QStringLiteral("disk"), QStringLiteral("sync"),
        QStringLiteral("passport"), QStringLiteral("uc"), QStringLiteral("appapi")
    };
    return w;
}

/// 常见目录 / 敏感路径字典
inline const QStringList &directories()
{
    static QStringList w = {
        QStringLiteral("robots.txt"), QStringLiteral("sitemap.xml"),
        QStringLiteral("crossdomain.xml"), QStringLiteral("security.txt"),
        QStringLiteral(".git/config"), QStringLiteral(".git/HEAD"),
        QStringLiteral(".svn/entries"), QStringLiteral(".env"),
        QStringLiteral(".env.bak"), QStringLiteral(".DS_Store"),
        QStringLiteral("admin/"), QStringLiteral("administrator/"),
        QStringLiteral("manage/"), QStringLiteral("manager/"),
        QStringLiteral("login"), QStringLiteral("login.jsp"),
        QStringLiteral("login.php"), QStringLiteral("login.html"),
        QStringLiteral("logout"), QStringLiteral("register"),
        QStringLiteral("api/"), QStringLiteral("api/v1/"),
        QStringLiteral("api/v2/"), QStringLiteral("swagger-ui.html"),
        QStringLiteral("swagger-ui/"), QStringLiteral("swagger/index.html"),
        QStringLiteral("v2/api-docs"), QStringLiteral("v3/api-docs"),
        QStringLiteral("api-docs"), QStringLiteral("actuator"),
        QStringLiteral("actuator/health"), QStringLiteral("actuator/env"),
        QStringLiteral("actuator/beans"), QStringLiteral("actuator/mappings"),
        QStringLiteral("heapdump"), QStringLiteral("env"),
        QStringLiteral("config"), QStringLiteral("config.json"),
        QStringLiteral("config.js"), QStringLiteral("settings.py"),
        QStringLiteral("web.config"), QStringLiteral("phpinfo.php"),
        QStringLiteral("info.php"), QStringLiteral("test.php"),
        QStringLiteral("console"), QStringLiteral("druid/index.html"),
        QStringLiteral("druid/"), QStringLiteral("jenkins/"),
        QStringLiteral("jenkins/script"), QStringLiteral("grafana/"),
        QStringLiteral("kibana/"), QStringLiteral("zabbix/"),
        QStringLiteral("phpmyadmin/"), QStringLiteral("pma/"),
        QStringLiteral("adminer.php"), QStringLiteral("mysql/"),
        QStringLiteral("solr/"), QStringLiteral("elasticsearch/"),
        QStringLiteral("_cat/indices"), QStringLiteral("nacos/"),
        QStringLiteral("nacos/v1/auth/users"), QStringLiteral("eureka/"),
        QStringLiteral("backup"), QStringLiteral("backup.zip"),
        QStringLiteral("backup.sql"), QStringLiteral("db.sql"),
        QStringLiteral("dump.sql"), QStringLiteral("www.zip"),
        QStringLiteral("web.zip"), QStringLiteral("site.zip"),
        QStringLiteral("wwwroot.zip"), QStringLiteral("test.zip"),
        QStringLiteral("1.zip"), QStringLiteral("data.zip"),
        QStringLiteral("upload/"), QStringLiteral("uploads/"),
        QStringLiteral("files/"), QStringLiteral("file/"),
        QStringLiteral("download/"), QStringLiteral("downloads/"),
        QStringLiteral("static/"), QStringLiteral("assets/"),
        QStringLiteral("images/"), QStringLiteral("img/"),
        QStringLiteral("css/"), QStringLiteral("js/"),
        QStringLiteral("js/config.js"), QStringLiteral("js/app.js"),
        QStringLiteral("index.php"), QStringLiteral("index.jsp"),
        QStringLiteral("index.action"), QStringLiteral("index.html"),
        QStringLiteral("default.aspx"), QStringLiteral("home"),
        QStringLiteral("dashboard"), QStringLiteral("portal"),
        QStringLiteral("user/"), QStringLiteral("users/"),
        QStringLiteral("user/list"), QStringLiteral("account/"),
        QStringLiteral("member/"), QStringLiteral("system/"),
        QStringLiteral("sys/"), QStringLiteral("status"),
        QStringLiteral("server-status"), QStringLiteral("server-info"),
        QStringLiteral("nginx_status"), QStringLiteral("metrics"),
        QStringLiteral("health"), QStringLiteral("healthz"),
        QStringLiteral("version"), QStringLiteral("versions"),
        QStringLiteral("changelog"), QStringLiteral("README.md"),
        QStringLiteral("readme.txt"), QStringLiteral("LICENSE"),
        QStringLiteral("package.json"), QStringLiteral("composer.json"),
        QStringLiteral("webpack.config.js"), QStringLiteral("gulpfile.js"),
        QStringLiteral("Makefile"), QStringLiteral("Dockerfile"),
        QStringLiteral("docker-compose.yml"), QStringLiteral("Vagrantfile"),
        QStringLiteral(".htaccess"), QStringLiteral(".htpasswd"),
        QStringLiteral(".bash_history"), QStringLiteral(".ssh/id_rsa"),
        QStringLiteral("id_rsa"), QStringLiteral("wp-login.php"),
        QStringLiteral("wp-admin/"), QStringLiteral("wp-config.php.bak"),
        QStringLiteral("xmlrpc.php"), QStringLiteral("dede/"),
        QStringLiteral("plus/"), QStringLiteral("uc_server/"),
        QStringLiteral("install/"), QStringLiteral("install.php"),
        QStringLiteral("setup/"), QStringLiteral("upgrade/"),
        QStringLiteral("phpMyAdmin/"), QStringLiteral("resin/"),
        QStringLiteral("weblogic/"), QStringLiteral("console/login/LoginForm.jsp"),
        QStringLiteral("manager/html"), QStringLiteral("host-manager/html"),
        QStringLiteral("examples/"), QStringLiteral("docs/"),
        QStringLiteral("doc/"), QStringLiteral("help/"),
        QStringLiteral("error"), QStringLiteral("403"),
        QStringLiteral("404"), QStringLiteral("500"),
        QStringLiteral("clientaccesspolicy.xml"),

        // ---------------- 版本控制泄露（扩展） ----------------
        QStringLiteral(".git/index"), QStringLiteral(".git/logs/HEAD"),
        QStringLiteral(".git/COMMIT_EDITMSG"), QStringLiteral(".gitignore"),
        QStringLiteral(".git-credentials"), QStringLiteral(".svn/wc.db"),
        QStringLiteral(".svn/"), QStringLiteral(".hg/"),
        QStringLiteral(".bzr/"),

        // ---------------- .env 变体 ----------------
        QStringLiteral(".env.local"), QStringLiteral(".env.dev"),
        QStringLiteral(".env.development"), QStringLiteral(".env.prod"),
        QStringLiteral(".env.production"), QStringLiteral(".env.test"),
        QStringLiteral(".env.save"), QStringLiteral(".env.old"),
        QStringLiteral(".env.example"),

        // ---------------- 应用配置文件 ----------------
        QStringLiteral("config.php"), QStringLiteral("config.php.bak"),
        QStringLiteral("application.yml"), QStringLiteral("application.properties"),
        QStringLiteral("appsettings.json"), QStringLiteral("credentials.json"),
        QStringLiteral("secrets.yml"),

        // ---------------- WordPress ----------------
        QStringLiteral("wp-config.php"), QStringLiteral("wp-config.php~"),
        QStringLiteral("wp-config.php.save"), QStringLiteral("wp-content/"),
        QStringLiteral("wp-includes/"), QStringLiteral("wp-json/"),
        QStringLiteral("readme.html"),

        // ---------------- 后台管理入口 ----------------
        QStringLiteral("admin.php"), QStringLiteral("admin/login.php"),
        QStringLiteral("manage/login.php"), QStringLiteral("backend/"),
        QStringLiteral("admincp/"),

        // ---------------- Swagger / OpenAPI 变体 ----------------
        QStringLiteral("api/v3/"), QStringLiteral("openapi.json"),
        QStringLiteral("openapi.yaml"), QStringLiteral("swagger.json"),
        QStringLiteral("swagger.yaml"),

        // ---------------- Spring Boot Actuator 子路径 ----------------
        QStringLiteral("actuator/info"), QStringLiteral("actuator/threaddump"),
        QStringLiteral("actuator/trace"), QStringLiteral("actuator/httptrace"),
        QStringLiteral("actuator/loggers"), QStringLiteral("actuator/configprops"),

        // ---------------- 监控 / 中间件 ----------------
        QStringLiteral("druid/sql.html"), QStringLiteral("druid/websession.html"),
        QStringLiteral("jenkins/manage"), QStringLiteral("zabbix.php"),
        QStringLiteral("adminer/"), QStringLiteral("solr/admin/"),
        QStringLiteral("_cluster/health"),

        // ---------------- 备份 / 源码包命名 ----------------
        QStringLiteral("backup.tar"), QStringLiteral("backup.tar.gz"),
        QStringLiteral("database.sql"), QStringLiteral("mysql.sql"),
        QStringLiteral("web.rar"), QStringLiteral("www.rar"),
        QStringLiteral("source.zip"), QStringLiteral("src.zip"),

        // ---------------- 常见目录 ----------------
        QStringLiteral("data/"), QStringLiteral("tmp/"),
        QStringLiteral("temp/"), QStringLiteral("logs/"),
        QStringLiteral("log/"), QStringLiteral("cache/"),
        QStringLiteral("private/"),

        // ---------------- 默认入口 / 测试文件 ----------------
        QStringLiteral("index.htm"), QStringLiteral("default.php"),
        QStringLiteral("main"), QStringLiteral("test/"),
        QStringLiteral("t.php"), QStringLiteral("shell.php"),
        QStringLiteral("1.php"),

        // ---------------- 项目 / 依赖清单 ----------------
        QStringLiteral("package-lock.json"), QStringLiteral("composer.lock"),
        QStringLiteral("yarn.lock"), QStringLiteral(".travis.yml"),
        QStringLiteral("requirements.txt"), QStringLiteral("pom.xml"),

        // ---------------- 密钥 / 敏感信息 ----------------
        QStringLiteral(".ssh/authorized_keys"), QStringLiteral("id_dsa"),
        QStringLiteral(".aws/credentials"), QStringLiteral(".netrc"),
        QStringLiteral("secret.txt"), QStringLiteral("secrets.txt"),

        // ---------------- CMS / 论坛 ----------------
        QStringLiteral("uc_client/"), QStringLiteral("dedecms/"),
        QStringLiteral("discuz/"), QStringLiteral("forum.php"),
        QStringLiteral("bbs/"), QStringLiteral("cgi-bin/"),

        // ---------------- Spring Boot Actuator 全量高价值端点 ----------------
        QStringLiteral("actuator/gateway/routes"), QStringLiteral("actuator/env"),
        QStringLiteral("actuator/configprops"), QStringLiteral("actuator/heapdump"),
        QStringLiteral("actuator/threaddump"), QStringLiteral("actuator/sessions"),
        QStringLiteral("actuator/httptrace"), QStringLiteral("actuator/auditevents"),
        QStringLiteral("actuator/scheduledtasks"), QStringLiteral("actuator/beans"),
        QStringLiteral("actuator/mappings"), QStringLiteral("actuator/conditions"),
        QStringLiteral("actuator/loggers"), QStringLiteral("actuator/metrics"),
        QStringLiteral("actuator/health"), QStringLiteral("actuator/info"),
        QStringLiteral("actuator/caches"), QStringLiteral("actuator/restart"),
        QStringLiteral("env"), QStringLiteral("gateway/routes"),

        // ---------------- Swagger / OpenAPI 更多变体 ----------------
        QStringLiteral("swagger-ui/index.html"), QStringLiteral("swagger-resources"),
        QStringLiteral("swagger-resources/configuration/ui"), QStringLiteral("v2/api-docs"),
        QStringLiteral("v3/api-docs/swagger-config"), QStringLiteral("api/swagger-ui.html"),
        QStringLiteral("doc.html"), QStringLiteral("swagger/index.html"),
        QStringLiteral("openapi/swagger.json"), QStringLiteral("api-docs/swagger.json"),

        // ---------------- 云元数据 / 云服务凭证（SSRF 高价值目标） ----------------
        QStringLiteral("latest/meta-data/"), QStringLiteral("latest/meta-data/iam/security-credentials/"),
        QStringLiteral("metadata/instance"), QStringLiteral("computeMetadata/v1/"),
        QStringLiteral("latest/user-data"),

        // ---------------- 配置 / 凭据文件更多变体 ----------------
        QStringLiteral(".env.production.local"), QStringLiteral(".env.development.local"),
        QStringLiteral(".env.staging"), QStringLiteral(".env.backup"),
        QStringLiteral(".env.dist"), QStringLiteral(".env.defaults"),
        QStringLiteral("application-prod.yml"), QStringLiteral("application-dev.yml"),
        QStringLiteral("application-test.yml"), QStringLiteral("application-local.yml"),
        QStringLiteral("application-prod.properties"), QStringLiteral("bootstrap.yml"),
        QStringLiteral("config/application.yml"), QStringLiteral("config/application.properties"),
        QStringLiteral(".htaccess.bak"), QStringLiteral("web.config.bak"),
        QStringLiteral("settings.xml"), QStringLiteral("database.yml"),
        QStringLiteral("db.php"), QStringLiteral("config.inc.php"),
        QStringLiteral("config.yaml"), QStringLiteral("config.toml"),

        // ---------------- 备份 / 源码包更多命名 ----------------
        QStringLiteral("www.zip"), QStringLiteral("www.tar.gz"),
        QStringLiteral("web.tar.gz"), QStringLiteral("backup.rar"),
        QStringLiteral("backup/backup.zip"), QStringLiteral("wwwroot.rar"),
        QStringLiteral("source.rar"), QStringLiteral("code.zip"),
        QStringLiteral("site.tar.gz"), QStringLiteral("webroot.zip"),
        QStringLiteral(".git.tar.gz"), QStringLiteral("dump.rdb"),
        QStringLiteral("database.bak"), QStringLiteral("db.bak"),
        QStringLiteral("1.sql"), QStringLiteral("data.sql"),

        // ---------------- 中间件 / 框架管理后台 ----------------
        QStringLiteral("solr/admin/cores"), QStringLiteral("solr/#/"),
        QStringLiteral("elasticsearch/"), QStringLiteral("kibana/"),
        QStringLiteral("grafana/login"), QStringLiteral("jenkins/login"),
        QStringLiteral("minio/"), QStringLiteral("minio/login"),
        QStringLiteral("rabbitmq/"), QStringLiteral("activemq/admin/"),
        QStringLiteral("zookeeper/"), QStringLiteral("dubbo/"),
        QStringLiteral("xxl-job-admin/"), QStringLiteral("xxl-job-admin/login"),
        QStringLiteral("seata/"), QStringLiteral("sentinel/"),
        QStringLiteral("spring-boot-admin/"), QStringLiteral("eureka/apps"),
        QStringLiteral("nacos/v1/console/"), QStringLiteral("consul/ui/"),
        QStringLiteral("vault/ui/"), QStringLiteral("prometheus/"),
        QStringLiteral("alertmanager/"),

        // ---------------- 文件上传 / 目录浏览 ----------------
        QStringLiteral("uploads/upload.php"), QStringLiteral("upload/file"),
        QStringLiteral("upload/image"), QStringLiteral("file/upload"),
        QStringLiteral("files/upload"), QStringLiteral("uploadify/"),
        QStringLiteral("kindeditor/"), QStringLiteral("ckeditor/"),
        QStringLiteral("umeditor/"), QStringLiteral("ueditor/"),

        // ---------------- API 测试 / 调试接口 ----------------
        QStringLiteral("graphiql"), QStringLiteral("graphql/graphiql"),
        QStringLiteral("api/graphql"), QStringLiteral("graphql"),
        QStringLiteral("debug/"), QStringLiteral("debug/vars"),
        QStringLiteral("trace"), QStringLiteral("telescope/"),
        QStringLiteral("horizon/"),

        // ---------------- 其他 CMS ----------------
        QStringLiteral("typecho/install.php"), QStringLiteral("empirecms/"),
        QStringLiteral("ecshop/"), QStringLiteral("shopex/"),
        QStringLiteral("jquery-upload/"), QStringLiteral("FCKeditor/"),
        QStringLiteral("kindeditor/upload"),

        // ---------------- 公开信息 / 元数据 ----------------
        QStringLiteral(".well-known/security.txt"),
        QStringLiteral(".well-known/change-password"), QStringLiteral(".well-known/"),
        QStringLiteral("humans.txt"), QStringLiteral("ads.txt"),
        QStringLiteral("manifest.json")
    };
    w.removeDuplicates();  // 分类扩充后条目可能跨组重复，去重避免无谓请求
    return w;
}

/// 常见端口列表（用于 common 模式）
/// 目录命中后的「下一层」浅字典：后台、上传、备份、临时目录经常就藏在已发现的目录里，
/// 顶层字典覆盖不到，一层递归的收益远大于把顶层字典加倍。
inline const QStringList &subDirectories()
{
    static const QStringList w = {
        QStringLiteral("admin/"), QStringLiteral("manage/"), QStringLiteral("backup/"),
        QStringLiteral("bak/"), QStringLiteral("old/"), QStringLiteral("temp/"),
        QStringLiteral("tmp/"), QStringLiteral("upload/"), QStringLiteral("uploads/"),
        QStringLiteral("files/"), QStringLiteral("data/"), QStringLiteral("db/"),
        QStringLiteral("conf/"), QStringLiteral("config/"), QStringLiteral("include/"),
        QStringLiteral("includes/"), QStringLiteral("install/"), QStringLiteral("test/"),
        QStringLiteral("dev/"), QStringLiteral("src/"), QStringLiteral("log/"),
        QStringLiteral("logs/"), QStringLiteral("web.config"), QStringLiteral(".env"),
        QStringLiteral(".git/config"), QStringLiteral("index.php.bak"),
        QStringLiteral("download/"), QStringLiteral("private/"),
    };
    return w;
}

/// 已命中源码 / 配置类文件时，推导可能残留的备份副本（编辑器与运维习惯留下的）
inline QStringList backupVariants(const QString &url)
{
    static const QStringList exts = {
        QStringLiteral(".php"),  QStringLiteral(".asp"),  QStringLiteral(".aspx"),
        QStringLiteral(".jsp"),  QStringLiteral(".jspx"), QStringLiteral(".do"),
        QStringLiteral(".action"), QStringLiteral(".js"), QStringLiteral(".json"),
        QStringLiteral(".xml"),  QStringLiteral(".yml"),  QStringLiteral(".yaml"),
        QStringLiteral(".ini"),  QStringLiteral(".conf"), QStringLiteral(".config"),
        QStringLiteral(".sql"),  QStringLiteral(".env"),
    };
    static const QStringList suffix = {
        QStringLiteral(".bak"), QStringLiteral("~"),     QStringLiteral(".old"),
        QStringLiteral(".swp"), QStringLiteral(".zip"),  QStringLiteral(".save"),
    };

    const QString path = QUrl(url).path().toLower();
    if (path.endsWith(QLatin1Char('/')))
        return QStringList();

    bool matched = false;
    for (const QString &e : exts) {
        if (path.endsWith(e)) {
            matched = true;
            break;
        }
    }
    if (!matched)
        return QStringList();

    QStringList out;
    for (const QString &s : suffix)
        out << url + s;
    return out;
}

inline const QVector<int> &commonPorts()
{
    static const QVector<int> p = {
        21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 82, 83, 84, 85, 88, 89,
        110, 111, 123, 135, 137, 138, 139, 143, 161, 162, 179, 389, 443,
        445, 465, 500, 514, 515, 520, 548, 554, 587, 623, 631, 636, 646,
        873, 902, 990, 993, 995, 1025, 1080, 1099, 1158, 1433, 1434, 1521,
        1701, 1723, 1883, 1900, 2049, 2082, 2083, 2181, 2222, 2375, 2376,
        2480, 3000, 3128, 3260, 3306, 3389, 3478, 3690, 4000, 4443, 4505,
        4506, 5000, 5001, 5432, 5555, 5601, 5672, 5900, 5901, 5984, 6000,
        6379, 6443, 7001, 7002, 7070, 7171, 7443, 8000, 8001, 8008, 8009,
        8010, 8030, 8069, 8080, 8081, 8082, 8083, 8088, 8090, 8091, 8161,
        8180, 8200, 8443, 8500, 8529, 8761, 8834, 8888, 8983, 9000, 9001,
        9042, 9060, 9090, 9091, 9092, 9100, 9160, 9200, 9300, 9443, 9500,
        9600, 9999, 10000, 10250, 11211, 15672, 16379, 27017, 27018, 28017,
        50000, 50070, 50075, 61616
    };
    return p;
}

/// 端口 -> 常见服务名
inline QString serviceByPort(int port)
{
    static const QHash<int, QString> m = {
        {21, QStringLiteral("FTP")}, {22, QStringLiteral("SSH")},
        {23, QStringLiteral("Telnet")}, {25, QStringLiteral("SMTP")},
        {53, QStringLiteral("DNS")}, {69, QStringLiteral("TFTP")},
        {80, QStringLiteral("HTTP")}, {110, QStringLiteral("POP3")},
        {111, QStringLiteral("RPCBind")}, {135, QStringLiteral("MSRPC")},
        {139, QStringLiteral("NetBIOS")}, {143, QStringLiteral("IMAP")},
        {161, QStringLiteral("SNMP")}, {389, QStringLiteral("LDAP")},
        {443, QStringLiteral("HTTPS")}, {445, QStringLiteral("SMB")},
        {465, QStringLiteral("SMTPS")}, {514, QStringLiteral("Syslog")},
        {548, QStringLiteral("AFP")}, {587, QStringLiteral("SMTP-Submission")},
        {636, QStringLiteral("LDAPS")}, {873, QStringLiteral("Rsync")},
        {993, QStringLiteral("IMAPS")}, {995, QStringLiteral("POP3S")},
        {1080, QStringLiteral("SOCKS")}, {1433, QStringLiteral("MSSQL")},
        {1521, QStringLiteral("Oracle")}, {1723, QStringLiteral("PPTP")},
        {1883, QStringLiteral("MQTT")}, {2049, QStringLiteral("NFS")},
        {2181, QStringLiteral("ZooKeeper")}, {2375, QStringLiteral("Docker")},
        {2376, QStringLiteral("Docker-TLS")}, {3000, QStringLiteral("Node/Grafana")},
        {3128, QStringLiteral("Squid")}, {3306, QStringLiteral("MySQL")},
        {3389, QStringLiteral("RDP")}, {3690, QStringLiteral("SVN")},
        {4443, QStringLiteral("HTTPS-Alt")}, {4505, QStringLiteral("SaltStack")},
        {5000, QStringLiteral("Flask/UPnP")}, {5432, QStringLiteral("PostgreSQL")},
        {5601, QStringLiteral("Kibana")}, {5672, QStringLiteral("RabbitMQ")},
        {5900, QStringLiteral("VNC")}, {5984, QStringLiteral("CouchDB")},
        {6379, QStringLiteral("Redis")}, {6443, QStringLiteral("K8s-API")},
        {7001, QStringLiteral("WebLogic")}, {7002, QStringLiteral("WebLogic-SSL")},
        {8000, QStringLiteral("HTTP-Alt")}, {8009, QStringLiteral("AJP")},
        {8080, QStringLiteral("HTTP-Proxy/Tomcat")}, {8081, QStringLiteral("HTTP-Alt")},
        {8088, QStringLiteral("HTTP-Alt")}, {8161, QStringLiteral("ActiveMQ")},
        {8443, QStringLiteral("HTTPS-Alt")}, {8500, QStringLiteral("Consul")},
        {8529, QStringLiteral("ArangoDB")}, {8761, QStringLiteral("Eureka")},
        {8888, QStringLiteral("HTTP-Alt")}, {8983, QStringLiteral("Solr")},
        {9000, QStringLiteral("PHP-FPM/Sonar")}, {9042, QStringLiteral("Cassandra")},
        {9090, QStringLiteral("WebSphere/Cockpit")}, {9092, QStringLiteral("Kafka")},
        {9100, QStringLiteral("Printer")}, {9200, QStringLiteral("Elasticsearch")},
        {9300, QStringLiteral("ES-Transport")}, {9443, QStringLiteral("HTTPS-Alt")},
        {9999, QStringLiteral("HTTP-Alt")}, {10000, QStringLiteral("Webmin")},
        {10250, QStringLiteral("Kubelet")}, {11211, QStringLiteral("Memcached")},
        {15672, QStringLiteral("RabbitMQ-UI")}, {27017, QStringLiteral("MongoDB")},
        {50070, QStringLiteral("HDFS")}, {61616, QStringLiteral("ActiveMQ")}
    };
    return m.value(port, QStringLiteral("unknown"));
}

/// 读取外部字典文件（每行一个条目，# 开头为注释）；失败时回退到内置字典
inline QStringList loadWordlist(const QString &filePath, const QStringList &fallback)
{
    if (filePath.trimmed().isEmpty())
        return fallback;

    QFile f(filePath);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
        return fallback;

    QStringList out;
    QTextStream in(&f);
    in.setEncoding(QStringConverter::Utf8);
    while (!in.atEnd()) {
        const QString line = in.readLine().trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#')))
            continue;
        out << line;
    }
    if (out.isEmpty())
        return fallback;
    out.removeDuplicates();  // 外部字典也可能有重复条目，避免重复请求
    return out;
}

} // namespace words
} // namespace src
