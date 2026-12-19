# 服务器监控

从烟神殿 SSH 的「服务器监控」功能独立出的 Linux Web 应用。应用直接部署在被监控服务器本机，使用浏览器登录，可查看实时 CPU、内存、磁盘和网络状态，排查重启记录，查看 SSH 登录尝试及疑似暴力破解来源，并管理 nftables 单 IP 封禁。它读取本机 `sshd` 日志和防火墙状态，不会通过 SSH 连接其他服务器。

应用仅依赖 Go 标准库，前端静态资源嵌入 Go 程序，不需要 Node.js、数据库或外部 CDN。登录密码在首次部署时生成并写入服务端权限为 `0600` 的 `/etc/server-monitor.env`。默认管理员用户名为 `admin`。

## Ubuntu / Debian 部署

### 一键部署和更新

适用于运行 systemd 的 Ubuntu 和 Debian 服务器（amd64、arm64）。远程命令需要 Bash、curl 和 CA 证书。以 root 登录时可省略 `sudo`。

首次部署

```bash
curl -fsSL https://raw.githubusercontent.com/FistBaoZi/server-monitor/main/deploy/deploy.sh | sudo bash
```

更新已安装的服务

```bash
curl -fsSL https://raw.githubusercontent.com/FistBaoZi/server-monitor/main/deploy/update.sh | sudo bash
```

已克隆仓库时，可在项目根目录执行 `sudo bash deploy/deploy.sh` 或 `sudo bash deploy/update.sh`。两种方式都会按 CPU 架构下载本仓库 [latest Release](https://github.com/FistBaoZi/server-monitor/releases/tag/latest) 的预编译包，校验 SHA-256 和程序架构，无需 GitHub 令牌或 Go 环境。刚推送的改动需要等 GitHub Actions 发布完成后才能安装。

脚本通过 APT 补齐缺少的依赖，包括 Python 3、sudo 和 OpenSSL。部署完成后在「防火墙管理」中先安装 nftables，再单独确认并迁移现有 UFW 规则。首次部署后请保存终端显示的管理员密码，默认监听 `127.0.0.1:28081`。

更新会保留 `/etc/server-monitor.env`、密码和数据目录，覆盖程序、辅助程序、sudoers 规则和 systemd 服务文件，并重启服务。安装失败或重启后服务未运行时，脚本会尝试还原这五个文件。更新脚本发现安装不完整时会退出。

### 手动部署

在 Linux 服务器安装 Go 1.26.2 或更新版本、sudo、Python 3 和 systemd。将本目录复制到服务器后运行：

```sh
cd server-monitor
chmod +x build.sh deploy/install.sh deploy/monitor-nftables
./build.sh
sudo ./deploy/install.sh
```

在公开仓库的 GitHub Releases 中下载 `latest` 附件，按服务器架构选择 `server-monitor-linux-amd64.tar.gz` 或 `server-monitor-linux-arm64.tar.gz`，上传后解压并安装：

```sh
tar -xzf server-monitor-linux-amd64.tar.gz
cd server-monitor
sudo bash ./deploy/install.sh
```

ARM64 服务器请选择 `server-monitor-linux-arm64.tar.gz`。预编译包无需在服务器安装 Go。

安装程序创建 `server-monitor` 专用系统账号，将其加入 `adm` 组以读取 systemd 日志，再安装 systemd 服务和受限防火墙辅助程序。服务默认只监听 `127.0.0.1:28081`。第一次安装时会生成随机管理员密码并显示在终端，密码也保存在 `/etc/server-monitor.env`。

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
sudo journalctl -u server-monitor.service -n 200 --no-pager
sudo journalctl -u nftables.service -n 100 --no-pager
```

登录面板后也可以打开「服务日志」查看本机 `server-monitor.service` 最近 200 行记录。防火墙操作失败时，服务日志会包含辅助脚本返回的错误和输出。该页面只读取当前服务器的服务日志。

## 一次登录管理多个节点

每台服务器都需要运行支持节点功能的版本。选择一台作为日常登录的管理端，其他服务器通过 HTTPS 提供监控数据。管理端需要能访问各节点的 HTTPS 地址并信任其证书。使用反向代理时，请保留 `Authorization` 请求头。

1. 在每台被监控服务器上登录一次，打开「节点管理」，点击「生成系统令牌」并复制。令牌只显示一次。
2. 登录管理端，进入「节点管理」→「添加节点」，填写名称、地址（例如 `https://monitor.example.com:8443`）和该服务器的令牌，点击「验证并添加」。
3. 在右上角切换节点，查看实时状态、重启日志、SSH 登录、白名单、防火墙规则和当前构建。节点管理页可以重命名本机、编辑远程节点的显示名称或替换令牌。命名只影响当前管理端的显示。

系统令牌默认只读。需要远程管理时，在每台被管理服务器的「节点管理 → 本机系统令牌」中开启「管理权限」。所有持有该令牌的管理端都能向这台服务器同步白名单、拉黑单个 IP 和启动更新。关闭开关可恢复只读。重新生成或撤销后旧令牌立即失效，新令牌需重新授权。移除节点仅删除管理端保存的连接信息。

**从旧版升级**时，请先将常用 SSH 管理 IP 和主节点的出口 IP 加入每台服务器的白名单。新版在启动时会检查已有日志。首次需要在主节点和每台旧版服务器分别使用「在线更新」或上方的 `deploy/update.sh` 升级一次，再为被管理节点的现有令牌开启管理权限。

- 在主节点选中「本机」，打开「在线更新 → 一键更新所有节点」。每台服务器单独检查最新版，已是最新的节点会跳过。远程请求全部返回后才会更新本机。部分节点失败时，其他节点继续处理。「已启动」表示更新任务已提交，重启后可切换节点查看当前构建。
- 进入「IP 白名单」，添加地址后点击「同步到所有节点」。同步会合并本机列表并去重，保留各节点已有地址。移除只作用于本机，如需撤销远端信任，请在对应节点移除。合并超过 256 个地址时，该节点保留原列表。
- 批量操作期间请保持浏览器页面打开。可以在控制台切换菜单或节点，回到本机原菜单查看各节点结果。
- 选中远程节点后，可在「SSH 登录」的登录记录或疑似来源中点击「拉黑」，也可在「防火墙管理」中输入单个 IP。封禁仅作用于选中的服务器。解除封禁和调整自动封禁开关需要登录目标服务器。

配置保存在 `MONITOR_DATA_DIR` 下的 `nodes.json`（默认 `/var/lib/server-monitor/nodes.json`，权限 `0600`）。被监控端只存本机令牌的哈希。管理端需保存已添加节点的令牌原文以便发起请求，请保护该文件及备份。

## GitHub 仓库在线更新

源码仓库为 `FistBaoZi/server-monitor`。推送到 `main` 后，GitHub Actions 会测试并构建 amd64、ARM64 部署包，更新固定的 `latest` Release。无需手工填写版本号。

首次部署后，登录管理页面并打开“在线更新”即可检查公开仓库的 latest Release，无需配置 GitHub 访问令牌。

启动此版本时会删除旧版本留下的 `github-token` 和 `github-token.tmp` 文件。此操作不会撤销 GitHub 上已签发的令牌。

检查到新构建后，可从页面启动更新。系统辅助程序会再次读取公开 Release，核对 GitHub 提供的附件 SHA-256 和服务器 CPU 架构，再替换程序并重启服务。启动健康检查失败时会尝试恢复上一份程序。更新过程使用安装器配置的受限 sudo 规则。

面板在线更新只更新 Go 程序。需要同步 nftables 辅助程序或 systemd 服务配置时，请在每台服务器运行部署更新脚本：`curl -fsSL https://raw.githubusercontent.com/FistBaoZi/server-monitor/main/deploy/update.sh | sudo bash`。该脚本会创建 nftables 规则目录并重启服务，使 systemd 的可写目录配置生效。

检查更新或安装失败时，可查看 `sudo journalctl -u server-monitor-updater.service -n 100 --no-pager` 获取系统更新任务日志。

## 从 Windows 工作站生成 Linux 程序

当前机器安装 Go 后，可在 PowerShell 中执行：

```powershell
./build-linux.ps1 # 默认 amd64，也可传入 -Architecture arm64
```

将 `dist/server-monitor-linux-amd64` 复制到服务器的 `dist/server-monitor`，同时复制 `deploy` 目录，再运行安装步骤。Go 的嵌入式静态页面已包含在这个二进制中。

## 功能和安全说明

- 实时状态约每 5 秒采样一次。启动与登录日志按需读取，时间显示为北京时间。
- SSH 登录记录和疑似来源会核对当前节点的防火墙规则。已存在单 IP 全端口入站拒绝规则的地址显示「已封禁」，包含手动添加的外部规则。若前面有放行规则，可在防火墙管理页核对生效顺序。
- 默认开启 SSH 自动封禁，保留已保存的开关设置。同一 IP 在当前日志样本中累计失败第 3 次即触发封禁，无效账号计入失败，成功登录不清零。10 分钟峰值仅供参考。服务启动时检查历史样本，监听到新的失败日志时触发检查，并每 30 秒复查。样本取最近 1200 行 SSH journal 日志，无可用记录时改读最近 3000 行 `/var/log/auth.log`。本机、受保护的管理地址、白名单和已有封禁会跳过。需要防火墙已启用且辅助程序有权限。
- 「IP 白名单」可管理最多 256 个单独的 IPv4 或 IPv6 地址。自动和手动封禁都会跳过可信地址，添加或同步时会尝试解除本应用添加的封禁。迁移前的外部 UFW 规则会保留在迁移结果中，不能通过本页面解除。
- 在线更新默认不执行。管理员可查看公开仓库的 latest Release，并手动启动更新。服务匿名读取发布信息和附件，更新包仍会校验 SHA-256 与服务器 CPU 架构。
- 防火墙写入需要安装脚本配置的受限辅助程序。服务账号不能直接执行其他 root 命令。拉黑前会重新读取规则，并保护当前浏览器访问地址和服务器本机地址。
- 登录使用 HttpOnly、SameSite Strict 会话 Cookie、CSRF 令牌和失败次数限制。默认 Cookie 要求 HTTPS。若临时通过本机 HTTP 调试，可在 `/etc/server-monitor.env` 中设置 `MONITOR_COOKIE_SECURE=false`，公网部署请保持 `true` 并使用 HTTPS。
- systemd 日志需要当前账号具备读取权限。安装脚本会将服务账号加入 `adm` 组。不同发行版若使用不同日志组，请相应调整服务的 `SupplementaryGroups`。
- 应用读取 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev`、本机 `df` 输出、`journalctl`、`last`、APT 和无人值守更新日志。日志缺失或权限不足时页面会显示可读提示。

## 本地开发

```sh
MONITOR_PASSWORD='请使用至少16位的本地测试密码' MONITOR_COOKIE_SECURE=false go run .
```

浏览器访问 `http://127.0.0.1:28081`。Windows 只能编译和预览应用登录界面，Linux 指标、系统日志和防火墙功能需要在 Linux 主机上运行。

### 防火墙后端

nftables 使用 IPv4 和 IPv6 集合管理封禁地址，新增和解除 IP 不会为每个地址创建独立规则。在「防火墙管理」页面先点击「安装 nftables」，此步骤不会更改当前 UFW 规则。确认当前 SSH 管理 IP 和主节点出口 IP 已加入白名单后，再点击「迁移规则并切换」。迁移会复制现有 UFW 规则、启用 nftables 持久化并停用 UFW。

迁移会保留本应用管理的封禁地址，外部 UFW 规则不会被当作本应用规则删除。
