# 部署与授权

## 镜像安装

在仓库根目录运行命令。源码构建、镜像仓库和离线导入任选一种。

**源码构建**

```sh
docker compose up -d --build
```

**GitHub Container Registry**

```sh
docker pull ghcr.io/platelett/cannlab:2.1.0
docker compose up -d --no-build
```

**离线导入**（以 Linux amd64 为例）

从 Release 下载压缩包和 SHA256SUMS，在 Linux 上先核对摘要。ARM64 将下面的 amd64 替换为 arm64。

```sh
grep '  cannlab-image-linux-amd64.tar.gz$' SHA256SUMS | sha256sum -c -
docker load -i cannlab-image-linux-amd64.tar.gz
docker tag ghcr.io/platelett/cannlab:2.1.0-amd64 ghcr.io/platelett/cannlab:2.1.0
docker compose up -d --no-build --pull never
```

## 网络入口

- API 使用容器内的 HTTP 8080。Compose 将它映射到 `127.0.0.1:8080`。在同一宿主机上用 Caddy 或其他反向代理终止 TLS。将 `Caddyfile.example` 里的主机名改成自己的域名。不要把未加密的管理接口直接发布到公网。
- SSH 使用 2210 到 2219 的 TCP 端口，一个实例对应一个端口。默认绑定宿主机回环地址。若要允许其他设备连接，请把 `.env` 的 `CANNLAB_SSH_BIND` 设置成网关的可达 IPv4 地址，配置访问控制，并将 `CANNLAB_SSH_HOST` 设为客户端可解析的主机名。自定义端口转换应保持外部端口与绑定端口一致。
- 修改 `.env` 后运行 `docker compose up -d`。重建容器会中断当前连接并清空临时登录。SSH 客户端首次连接前，通过可信管理连接运行 `./lab port hostkey | ssh-keygen -lf -` 对照指纹。
- 网关需要访问 GitCode、CANNLab 的 HTTPS 和 WSS 服务。账号需具备平台相应资源的访问权限。

## 管理员操作

在网关目录运行 `./lab auth login` 输入 GitCode Token。默认 Token 只保留至容器停止。可选 `--persist` 将其明文写入受限的 Docker 卷。只有显式使用 `./lab auth login --gitcode` 时，包装脚本才从本机 GitCode CLI 读取登录。重复登录不同账号即可切换。

```sh
./lab auth status --check
./lab auth switch -u alice
./lab -u alice list
./lab port bind 2210 alice my-lab
./lab port list
```

将示例的账号、实例名和实例 ID 替换为自己的值。以下命令将 API Key 限定为一个实例。Key 只显示一次。用可信的保密渠道交付，避免放进命令参数、仓库和日志。登记设备的公钥时，只传输 .pub 文件。

```sh
ID=replace_with_full_instance_id
./lab key create --name laptop --accounts alice --instances "$ID" --scopes read,ssh --ttl 720h
./lab key ssh-add laptop alice "$ID" laptop < laptop.pub
./lab key ssh-list laptop alice "$ID"
```

API Key 过期或撤销后关联公钥同时失效。删除一把公钥使用 `./lab key ssh-remove laptop alice "$ID" laptop`。整份授权用 `./lab key revoke laptop` 撤销。解除映射用 `./lab port unbind 2210 "$ID"`，不会删除云实例。账号退出会解除其相关授权。已建立的 SSH 会话每 5 秒复核，撤权不撤回已提交给云端的任务。

## 权限

| 名称 | 能力 |
|---|---|
| read | 列表、详情和规格导出。客户端用它解析实例。 |
| start、stop | 分别允许开机和关机。 |
| create | 创建环境。限定实例列表的 Key 不允许获得此权限。 |
| delete | 预览和提交删除。配对实例需要同时获得两个实例的授权。 |
| exec | 经 HTTPS 以云实例用户身份执行命令。无需 SSH 客户端密钥。 |
| ssh | 持已登记公钥对应的私钥连接云实例，包含交互式 Shell、SFTP 和回环 TCP 转发。 |
| ssh-keys | 允许管理此 API Key 自身的实例公钥，需要 read 和 ssh。 |

`--accounts` 和 `--scopes` 使用逗号分隔。省略 `--instances` 会覆盖所选账号下的全部实例，包括将来新增的实例。SSH 仍需单独为每个实例登记公钥。`--instances` 限定一个账号的明确实例 ID 列表。默认权限为 read，有效期默认 30 天、最长 365 天。`./lab key list` 查看当前范围。

只有需要自助登记的设备才应开启 `./lab key ssh-manage laptop on`，用 `off` 关闭。一个实例上同一公钥只能属于一份有效授权。跨实例要分别登记。端口改绑不会让新实例继承旧实例的公钥。

## 远端电脑

```sh
export CANNLAB_API_URL=https://gateway.example.com
export CANNLAB_SSH_HOST=ssh.example.com
cannlab auth login
cannlab list
cannlab ssh-config my-lab
cannlab ssh my-lab
```

HTTPS 地址可包含端口，不加路径。Windows PowerShell 使用 `$env:CANNLAB_API_URL = 'https://gateway.example.com'` 设置地址。API Key 默认按 HTTPS 地址分开保存在用户配置目录中。`CANNLAB_KEY_FILE` 可指定单独的文件，同一文件不要跨网关共用。`cannlab auth logout` 只移除本机副本。

有管理权限时，可以运行以下命令。客户端校验并上传单行 OpenSSH 公钥。SSH 使用系统 OpenSSH。非默认密钥可设置 `CANNLAB_IDENTITY_FILE` 为密钥路径，并保留同名 .pub 文件。CLI 只尝试匹配当前授权的身份。普通 SSH 依据本机配置选择身份。

```sh
cannlab ssh-key add my-lab ~/.ssh/id_ed25519.pub laptop
cannlab ssh-key list my-lab
cannlab ssh-key remove my-lab laptop
```

使用标准客户端时，按 `cannlab ssh-config` 输出配置 SSH 别名。可使用 `ssh cannlab-2210`、`sftp cannlab-2210` 或 VS Code Remote-SSH。网关仅允许向云实例回环地址转发 TCP，未开放远程反向转发、SSH Agent 转发或 Unix socket 转发。

短命令可使用 `cannlab exec my-lab -- uname -m`，约 60 秒超时，每个输出流最多 1 MiB。交互和长任务使用 SSH。若创建、删除或开关机超时，先核对列表和平台状态。创建规格只包含选定的模板与资源字段，实际平台支持和配额以平台为准。
