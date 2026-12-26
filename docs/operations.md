# 部署与授权

## 镜像安装

在仓库根目录运行命令。源码构建、镜像仓库和离线导入任选一种。

**源码构建**

```sh
docker compose up -d --build
```

**GitHub Container Registry**

```sh
docker pull ghcr.io/platelett/cannlab:4.1.0
docker compose up -d --no-build
```

**离线导入**（以 Linux amd64 为例）

从 Release 下载压缩包和 SHA256SUMS，在 Linux 上先核对摘要。ARM64 将下面的 amd64 替换为 arm64。

```sh
grep '  cannlab-image-linux-amd64.tar.gz$' SHA256SUMS | sha256sum -c -
docker load -i cannlab-image-linux-amd64.tar.gz
docker tag ghcr.io/platelett/cannlab:4.1.0-amd64 ghcr.io/platelett/cannlab:4.1.0
docker compose up -d --no-build --pull never
```

## 网络入口

- API 使用容器内的 HTTP 8080。Compose 将它映射到 `127.0.0.1:8080`。在同一宿主机上用 Caddy 或其他反向代理终止 TLS。将 `Caddyfile.example` 里的主机名改成自己的域名。不要把未加密的管理接口直接发布到公网。
- SSH 使用 2210 到 2219 的 TCP 端口，一个实例对应一个端口。默认绑定宿主机回环地址。若要允许其他设备连接，请把 `.env` 的 `CANNLAB_SSH_BIND` 设置成网关的可达 IPv4 地址，配置访问控制，并将 `CANNLAB_SSH_HOST` 设为客户端可解析的主机名。自定义端口转换应保持外部端口与绑定端口一致。
- 修改 `.env` 后运行 `docker compose up -d`。重建容器会中断当前连接并清空临时登录。SSH 客户端首次连接前，通过可信管理连接运行 `./lab port hostkey | ssh-keygen -lf -` 对照指纹。
- 网关需要访问 GitCode、CANNLab 的 HTTPS 和 WSS 服务。账号需具备平台相应资源的访问权限。

## 从 v4.0 升级

先清空队列并结束旧会话，停止实例后备份整个 `/auth`、`/trust` 和原镜像。首次启动自动迁移 SQLite，保留已有账号、端口、用户和授权。回滚时需同时还原原数据库。请同步升级 CLI。旧的 `admin-ssh` 认证路径已替换为与作业相同的 Rust SSH 客户端，支持终端和管道输入，不再写出临时 SSH 私钥。

参阅[项目和设备策略](workspaces.md)。设备策略不支持的节点会拒绝初始化。回滚前请关闭实例，确保临时设备 ACL 以及监控进程随实例重建清除。切勿让仍在运行的 v4.0 会话与新控制器混用。

## 从 v3 升级

停服并备份数据库和密钥。首次启动会迁移 v3 SQLite 数据，旧公钥只有唯一匹配的有效 SSH 授权时才自动绑定，否则需管理员核对并重新登记。原有 Key 不自动增加 jobs 权限。回滚需恢复旧数据库及镜像。不得并行运行两个控制器。v2 JSON 数据不自动导入。

## 实例前提

只用于平台和管理员明确授权的环境。目标实例需要 Linux、可持久化的 /home、可执行的 /run、sha256sum、getent、GNU tar、zstd、Bash、useradd、groupadd、usermod 和支持非交互 sudo 的平台管理账号。SFTP 需要 /usr/lib/openssh/sftp-server。首次启用前请核对这些路径和适用的平台规则。普通用户不会加入管理账号的组。实例没有现成的 NPU 设备时，不要求有 NPU。

## 管理员操作

在网关主机使用 `./lab`。示例中 team 是 GitCode 登录名，my-lab 是实例名称，alice 是实例内部的 Linux 用户。三者含义不同。INSTANCE_ID 从 list 输出复制完整 ID。第一个 laptop 是设备标签，第二个是授权名。Key 只输出一次，请保密。

```sh
./lab auth login
./lab auth status --check
./lab list
./lab port bind 2210 team my-lab
./lab user add my-lab alice
./lab key create --name laptop --accounts team --instances INSTANCE_ID --users alice --scopes read,ssh,jobs,start,stop --ttl 720h
./lab ssh-key add my-lab alice laptop laptop < laptop.pub
./lab user list my-lab
./lab port config
./lab port hostkey | ssh-keygen -lf -
```

平台登录提示输入 GitCode Token。默认只保存到容器内存，停止容器后需重新登录。加 `--persist` 将其以明文保存在权限 0600 的 SQLite 文件中。也可用 `./lab auth login --gitcode` 显式接入当前主机的 GitCode CLI。多账号用 `./lab auth switch -u team`，单次操作用 `./lab -u team user list my-lab`。

只把设备公钥提供给管理员。已登记公钥以 SHA256 指纹、标签和唯一编号保存。每个用户允许多把公钥。管理账号无法从公开端口登录。只有可访问本地 Docker 的管理员能运行 `./lab admin-ssh my-lab` 进行维护。审计记录可通过 `./lab audit` 查看最近 100 条。

## 授权

请将 INSTANCE_ID 替换为 list 第一列中的完整实例 ID。将 API Key 通过可信的保密渠道交给设备所有者，命令只输出一次。以下示例为另一台设备授权。

```sh
./lab key create --name desktop --accounts team --instances INSTANCE_ID --users alice --scopes read,ssh --ttl 720h
./lab key list
```

| 权限 | 能力 |
|---|---|
| read | 查询实例与规格。CLI 需要它解析实例名。 |
| start、stop | 开、关整个实例，影响该实例上的所有用户。 |
| create | 创建实例，仅适用于未限制具体 ID 的授权。 |
| delete | 删除实例，配对删除需要两个实例均在授权范围内。 |
| users | 管理指定 Linux 用户。手动执行整机 sync 需要 --users '*'。 |
| ssh | 已登记的用户公钥可通过 SSH 登录。 |
| ssh-keys | 管理指定用户的公钥，需要 read 和 ssh。 |
| jobs | 按用户提交、查询、跟踪日志和取消作业。拥有 users 权限时可管理授权用户的其他作业。 |
| exec | 通过 HTTPS 以指定普通用户身份执行命令，无需 SSH 公钥。 |

--accounts、--instances、--users 和 --scopes 支持逗号分隔。省略 --instances 会覆盖所选账号的全部实例，包括将来新增的实例。限定 ID 时只允许指定一个 GitCode 账号。jobs、ssh、exec、users、ssh-keys 都需要显式指定 Linux 用户范围。--users '*' 拥有该范围内所有当前和未来用户的相应权限，仅交给可信管理员。预设有效期 30 天，最长 365 天。

**设备公钥绑定到具体的 API Key。** 普通 SSH 只发送公钥认证。网关核对实例、Linux 用户、设备指纹和登记时绑定的授权。吊销或过期后，其他授权不会自动接管该公钥。重新分配时先移除原绑定，再登记公钥。通过 CLI 登记时绑定当前 Key，本地管理员可在标签后指定授权名。没有唯一匹配项时必须显式指定。

```sh
./lab ssh-key remove my-lab alice laptop
./lab key revoke laptop
./lab user disable my-lab alice
```

## 客户端

```sh
export CANNLAB_API_URL=https://gateway.example.com
export CANNLAB_SSH_HOST=ssh.example.com
cannlab auth login
cannlab auth status
cannlab list
cannlab ssh my-lab --user alice
cannlab ssh-config my-lab
```

客户端用网关 API Key 登录。HTTPS 地址可包含端口，不加路径。Windows PowerShell 示例为 `$env:CANNLAB_API_URL = 'https://gateway.example.com'`。默认按网关地址分开保存 Key。`CANNLAB_KEY_FILE` 可指定凭证文件。客户端只会选择和注册公钥匹配的本机 SSH 身份，非默认路径可用 `CANNLAB_IDENTITY_FILE` 指定。保留对应 .pub 文件。

将 `cannlab ssh-config` 输出核对后合并到 OpenSSH 配置，即可使用 `ssh cannlab-2210-alice`、`sftp cannlab-2210-alice` 或 VS Code Remote-SSH。使用自定义密钥时在配置中添加 IdentityFile。CLI 有多个可选用户时需要 --user。短命令可用 `cannlab exec my-lab --user alice -- uname -m`，请求总超时约 100 秒，每个输出流最多 2 MiB。长任务推荐使用 submit。

## 用户的生命周期

以下操作要求相应管理权限。用户清单也可在实例关机时调整，网关不会因此开机。

```sh
cannlab user add my-lab bob
cannlab user list my-lab --json
cannlab ssh-key add my-lab bob bob.pub workstation
cannlab ssh-key list my-lab bob
cannlab user disable my-lab bob
cannlab user enable my-lab bob
cannlab user sync my-lab
cannlab ssh-key remove my-lab bob workstation
cannlab user remove my-lab bob
```

- 每个实例从 2001 至 2999 按顺序分配相同数值的 UID 和 GID。同名用户或编号冲突会停止同步，已有非托管用户不会被接管。
- disable 拒绝新登录、保留公钥。remove 同时清除公钥。两者都保留 UID、目录和数据，不执行 userdel 或删除文件。enable 恢复原身份。已建立的 SSH 会话每 5 秒检查授权，禁用会请求取消该用户的队列作业，已脱离网关的进程需要单独检查。
- 网关启动时、检测到实例重新开机时、手动同步时以及建立用户会话前执行核对。后台约 45 秒一轮，运行中约每 10 分钟复核。pending 为等待同步，ready 为通过，failed 为未完成。失败时检查管理员 sudo、UID 冲突、主目录归属、主机密钥和 NPU 设备权限，然后重新执行 sync。平台重建导致的主机密钥变化必须由管理员独立核实。
- 用户主目录设为 0700。如果 /home 可由组或其他用户写入，初始化会在保留原权限的基础上增加 sticky bit，阻止用户互相重命名或删除主目录。已存在的主目录需要正确的 UID/GID，不会递归修改文件归属。NPU 登录会话包含标准 Ascend 驱动库路径。特定镜像装在管理用户私有目录里的软件包不自动共享。
