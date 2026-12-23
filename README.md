# CANNLab CLI & SSH Gateway

从任意一台装有 OpenSSH 的电脑管理自己的 CANNLab 云开发环境。客户端只需要一个 Go 可执行文件。网关负责平台登录、实例授权和 SSH 转发，运行时不依赖 VS Code。

[下载客户端和镜像](https://github.com/platelett/cannlab/releases/latest) · [部署与权限](docs/operations.md) · [安全说明](SECURITY.md) · [MIT](LICENSE)

An independent, self-hosted Go client and SSH gateway for CANNLab. This is a community project, unaffiliated with the platform. Use it only for environments you are authorized to manage. The platform interfaces may change without notice.

## v3.0.0

同一实例上的 Linux 用户共享一个 SSH 端口，各有独立的 UID、主目录和设备公钥。网关使用 SQLite 记录目标状态。实例重新开机后，网关按原有 UID/GID 恢复用户，保留持久化主目录中的文件。平台管理账号仅用于内部维护。

**升级前请阅读[部署与授权](docs/operations.md)。** v3 不导入 v2 的 JSON 数据或旧授权。网关管理员需要重新登录、绑定端口、建立用户和签发新的 API Key。

## 使用客户端

管理员已部署网关并分配权限时，从 [Releases](https://github.com/platelett/cannlab/releases/latest) 下载与系统对应的文件。macOS 和 Linux 将其命名为 `cannlab` 并授予执行权限，Windows 使用 `cannlab.exe`。也可以使用 Go 1.26 或更高版本安装。

```sh
go install github.com/platelett/cannlab/v3/cmd/cannlab@v3.0.0
```

在终端中填入管理员提供的地址。HTTPS 地址只填协议、主机名和可选端口。SSH 主机和 API 同域时可以省略第二个变量。

```sh
export CANNLAB_API_URL=https://gateway.example.com
export CANNLAB_SSH_HOST=ssh.example.com

cannlab auth login
cannlab auth status
cannlab list
cannlab ssh my-lab --user alice
```

登录提示会隐藏输入。这里输入网关 API Key。GitCode Token 只在自托管网关上使用。想用 VS Code Remote-SSH、SCP 或 SFTP 时，运行 `cannlab ssh-config`，核对后将输出合并进自己的 OpenSSH 配置。

| 任务 | 命令 |
|---|---|
| 选择默认账号 | `cannlab auth switch -u alice` |
| 临时切换账号 | `cannlab -u alice list --json` |
| 查询实例 | `cannlab show my-lab` |
| 开机与关机 | `cannlab start my-lab`、`cannlab stop my-lab` |
| 非交互执行 | `cannlab exec my-lab --user alice -- uname -m` |
| 用户列表 | `cannlab user list my-lab` |
| 新增用户 | `cannlab user add my-lab alice` |
| 同步账号 | `cannlab user sync my-lab` |
| 暂停登录 | `cannlab user disable my-lab alice` |
| 查看授权公钥 | `cannlab ssh-key list my-lab alice` |
| 创建预览 | `cannlab spec my-lab new-lab > stage.local.json`，再运行 `cannlab create < stage.local.json` |
| 删除预览 | `cannlab delete my-lab` |

创建会消耗平台配额，实际提交需加 `--apply`。删除不可恢复，需使用预览给出的 `--confirm` 值。SSH 不自动开机。退出客户端或关闭网关不会停止云实例。

## 自托管网关

需要 Docker Compose v2+ 和 Bash。默认只在宿主机回环地址发布端口。请在自己控制的主机上运行，先检查 Compose 文件。

```sh
git clone --branch v3.0.0 https://github.com/platelett/cannlab.git
cd cannlab
cp .env.example .env
docker compose up -d --build
./lab auth login
./lab list
```

管理员可以直接使用 `./lab` 管理云端实例。要给其他电脑使用，请继续完成[HTTPS 入口、实例授权与 SSH 端口绑定](docs/operations.md)。仓库不提供公共网关、平台账号或算力。

网关镜像支持 Linux amd64 和 arm64。既可以使用 GHCR，也可以从 Release 导入对应架构的离线镜像。详见[镜像安装](docs/operations.md#镜像安装)。

## 使用标准 SSH

假设管理员为 my-lab 分配了 TCP 2210，并登记了对应的设备公钥。不同的 Linux 用户使用同一个端口。

```sh
ssh -p 2210 alice@ssh.example.com
ssh -p 2210 bob@ssh.example.com
sftp -P 2210 alice@ssh.example.com
```

## 两条访问路径

```text
cannlab CLI    ── HTTPS + API Key ──► 反向代理 ──► 网关 ──► GitCode / CANNLab
OpenSSH 客户端 ── SSH + 客户端公钥 ────────────────► 网关 ── SSH over WSS ──► 云实例
```

网关终止两段独立的 SSH 连接，能接触会话明文。账号权限、实例范围、SSH 公钥和有效期由服务端校验。请阅读[信任边界](SECURITY.md)后再向其他用户签发授权。

## 开发

```sh
go mod verify
go test -race ./...
go vet ./...
./client-build.sh dist
docker compose build
```

单元测试使用模拟响应，不需要真实 GitCode Token。主模块构建网关，`cmd/cannlab` 构建独立客户端。`lab` 是在网关主机上调用 Compose 的 Bash 脚本。发布镜像使用带版本标签的 GitHub Actions 工作流。

本项目采用 MIT 许可证。第三方依赖保留各自的授权，见 [NOTICE](NOTICE.md)。
