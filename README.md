# 服务器监控

从烟神殿 SSH 的「服务器监控」功能独立出的 Linux Web 应用。应用直接部署在被监控服务器本机，使用浏览器登录，可查看实时 CPU、内存、磁盘和网络状态，排查重启记录，查看 SSH 登录尝试及疑似暴力破解来源，并管理 UFW 单 IP 封禁。它读取本机 `sshd` 日志和 UFW 状态，不会通过 SSH 连接其他服务器。

应用仅依赖 Go 标准库，前端静态资源嵌入 Go 程序，不需要 Node.js、数据库或外部 CDN。登录密码在首次部署时生成并写入服务端权限为 `0600` 的 `/etc/server-monitor.env`。默认管理员用户名为 `admin`。

## Ubuntu / Debian 部署

在 Linux 服务器安装 Go 1.26.2 或更新版本、sudo、Python 3、systemd 和 UFW。将本目录复制到服务器后运行：

```sh
cd server-monitor
chmod +x build.sh deploy/install.sh deploy/monitor-ufw
./build.sh
sudo ./deploy/install.sh
```

在私有仓库的 GitHub Releases 中下载 `latest` 附件，按服务器架构选择 `server-monitor-linux-amd64.tar.gz` 或 `server-monitor-linux-arm64.tar.gz`，上传后解压并安装：

```sh
tar -xzf server-monitor-linux-amd64.tar.gz
cd server-monitor
sudo bash ./deploy/install.sh
```

ARM64 服务器请选择 `server-monitor-linux-arm64.tar.gz`。预编译包无需在服务器安装 Go。

安装程序创建 `server-monitor` 专用系统账号，将其加入 `adm` 组以读取 systemd 日志，再安装 systemd 服务和受限 UFW 辅助程序。服务默认只监听 `127.0.0.1:28081`。第一次安装时会生成随机管理员密码并显示在终端，密码也保存在 `/etc/server-monitor.env`。

建议通过 Nginx 或 Caddy 配置 HTTPS 后访问。Nginx 可使用如下反向代理片段：

```nginx
location / {
    proxy_pass http://127.0.0.1:28081;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

示例服务配置只信任本机代理地址。不要把 `MONITOR_TRUSTED_PROXIES` 设为不受信任的网络段。Nginx 反向代理应覆盖转发头，如上例所示。若需要调整管理员密码、监听地址或代理网段，编辑 `/etc/server-monitor.env` 后执行 `sudo systemctl restart server-monitor`。

查看服务日志和状态：

```sh
sudo systemctl status server-monitor
sudo journalctl -u server-monitor -n 100 --no-pager
```

## 私有 GitHub 仓库在线更新

源码仓库为 `FistBaoZi/server-monitor`。推送到 `main` 后，GitHub Actions 会测试并构建 amd64、ARM64 部署包，更新固定的 `latest` Release。无需手工填写版本号。

首次部署后，登录管理页面并打开“在线更新”。在 GitHub 创建一个仅授权 `FistBaoZi/server-monitor`、只读 `Contents` 权限的 Fine-grained personal access token，将其粘贴到页面并保存。服务器只在 `/var/lib/server-monitor/github-token` 中以 `0600` 权限保存令牌，页面和 API 不会回传令牌原文。令牌只用于读取私有 Release 和下载附件。令牌过期或撤销后，可在此页面替换。

检查到新构建后，可从页面启动更新。系统辅助程序会再次读取私有 Release，核对 GitHub 提供的附件 SHA-256 和服务器 CPU 架构，再替换程序并重启服务。启动健康检查失败时会尝试恢复上一份程序。更新过程使用安装器配置的受限 sudo 规则。

检查更新或安装失败时，可查看 `sudo journalctl -u server-monitor-updater.service -n 100 --no-pager` 获取系统更新任务日志。

## 从 Windows 工作站生成 Linux 程序

当前机器安装 Go 后，可在 PowerShell 中执行：

```powershell
./build-linux.ps1 # 默认 amd64，也可传入 -Architecture arm64
```

将 `dist/server-monitor-linux-amd64` 复制到服务器的 `dist/server-monitor`，同时复制 `deploy` 目录，再运行安装步骤。Go 的嵌入式静态页面已包含在这个二进制中。

## 功能和安全说明

- 实时状态约每 5 秒采样一次。启动与登录日志按需读取，时间显示为北京时间。
- 服务默认开启自动封禁。为保护管理入口，首次成功登录前后台会等待登记管理地址。完成首次登录后，服务每 30 秒在后台检查一次，无需保持监控页面打开。某 IP 在 10 分钟内至少失败 5 次且近期无成功记录时会自动拉黑，无效账号尝试也计入失败次数。只有 UFW 已启用且辅助程序权限正常时才能写入规则。
- 在线更新默认不执行。管理员保存只读私有仓库访问令牌后，可查看 latest Release 并手动启动更新。更新令牌不会显示在页面、API 响应或服务日志中。
- UFW 写入需要安装脚本配置的受限辅助程序。服务账号不能直接执行其他 root 命令。拉黑前会重新读取规则，并保护当前浏览器访问地址和服务器本机地址。
- 登录使用 HttpOnly、SameSite Strict 会话 Cookie、CSRF 令牌和失败次数限制。默认 Cookie 要求 HTTPS。若临时通过本机 HTTP 调试，可在 `/etc/server-monitor.env` 中设置 `MONITOR_COOKIE_SECURE=false`，公网部署请保持 `true` 并使用 HTTPS。
- systemd 日志需要当前账号具备读取权限。安装脚本会将服务账号加入 `adm` 组。不同发行版若使用不同日志组，请相应调整服务的 `SupplementaryGroups`。
- 应用读取 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev`、本机 `df` 输出、`journalctl`、`last`、APT 和无人值守更新日志。日志缺失或权限不足时页面会显示可读提示。

## 本地开发

```sh
MONITOR_PASSWORD='请使用至少16位的本地测试密码' MONITOR_COOKIE_SECURE=false go run .
```

浏览器访问 `http://127.0.0.1:28081`。Windows 只能编译和预览应用登录界面，Linux 指标、系统日志和 UFW 功能需要在 Linux 主机上运行。
