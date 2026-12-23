# CANNLab 4.0.0

用一条命令把任务交给网关。关机时按需启动 NPU 实例，运行结束后等待下一项任务，空闲时自动关机。提交后可断开客户端。网关同时提供多账号管理、标准 SSH、SFTP 和 Linux 用户恢复。

[下载 CLI 和镜像](https://github.com/platelett/cannlab/releases/latest) · [部署与权限](docs/operations.md) · [安全说明](SECURITY.md) · [MIT](LICENSE)

Independent Rust CLI, SSH gateway and on-demand job scheduler for CANNLab. This community project is unaffiliated with the platform. Use only with authorized environments. Platform interfaces may change without notice.

## 从客户端提交作业

从 Release 下载 macOS、Linux 或 Windows 对应的 CLI，核对 SHA256SUMS。将它命名为 `cannlab` 或 `cannlab.exe`，在 Unix 上加执行权限。也可在仓库根目录执行 `cargo install --locked --path crates/cli`。下面的例子使用管理员分配的网关 API Key、云实例 my-lab 和 Linux 用户 alice。

```sh
export CANNLAB_API_URL=https://gateway.example.com
export CANNLAB_SSH_HOST=ssh.example.com
cannlab auth login
cannlab list
cannlab run my-lab --user alice --time 30s -- id
cannlab submit my-lab train.sh --user alice --time 30m --name experiment
cannlab queue my-lab
cannlab logs my-lab 2 -f
cannlab cancel my-lab 2
cannlab history my-lab
cannlab usage my-lab
```

`run` 等待作业结束并输出日志。`submit` 只上传 Bash 脚本，返回作业 ID。示例中的 2 应换成实际 ID。工作目录是实例上该用户的主目录，请提前放好代码和数据。结束客户端不会取消作业，取消需显式执行 `cancel`。`--json` 便于脚本调用。多个 GitCode 账号可以用 `cannlab auth switch -u team` 切换，或执行 `cannlab -u team list`。

## 调度规则

- 每个实例一条持久化 FIFO 队列，最多 128 项未结束作业，同时执行一项。不同实例可以并行。每项默认 1 小时，支持 1 秒到 4 小时，格式为 `90s`、`30m`、`2h` 或 `HH:MM:SS`。限时从 Runner 启动任务时计算。脚本和合并日志分别保留最多 512 KiB。历史查询返回最近 200 条。
- 提交需 `read,jobs` 和相应 Linux 用户权限。关机时自动启动还需 `start,stop`。网关在调度时重新校验权限。撤销 Key 会取消等待中的工作，运行中的工作在控制器下一次成功连接时收到取消请求。
- 手动开机的实例由用户自行关机。调度器启动的实例在队列清空、网关 SSH 和 exec 会话退出后，默认空闲 180 秒自动关机。环境变量 `CANNLAB_IDLE_SECONDS` 可设为 15 到 86400。需要接管空闲实例时执行 `cannlab start my-lab`。平台网页及其他直连会话无法被本服务识别。
- 有排队或运行中的作业时暂停新的交互登录和手动电源操作。已有会话会延后调度。调度器断线后查询原作业状态，不会自动重放不确定的提交。`UNKNOWN` 代表等待确认，`LOST` 需检查实例和输出后再决定是否重提。
- `usage` 展示用户作业卡秒、作业总卡时以及整台实例自动开机区间的估算卡时。卡数由实例描述识别。自动开机区间包含启动、空闲和关机等待，手动开机不计入此项。两项有重叠，不能相加。最终扣费以平台为准。
- 网关断电、平台故障、Token 失效或开机响应不明确可能导致无法自动关机。Runner 本地执行限时，依靠进程组结束前台工作。请保持网关在线并检查平台余额。不要让任务自行脱离进程组。

## 交互与管理

```sh
cannlab show my-lab
cannlab start my-lab
cannlab user list my-lab
cannlab exec my-lab --user alice -- uname -m
cannlab ssh-config my-lab
cannlab ssh my-lab --user alice
ssh -p 2210 alice@ssh.example.com
cannlab stop my-lab
cannlab spec my-lab new-lab > new.local.json
cannlab create < new.local.json
cannlab delete my-lab
```

创建和删除默认只预览。核对后创建需 `--apply`，删除需 `--confirm` 加预览返回的确认值。配对删除需同时授权所有目标。删除前请自行备份数据。

## 部署和开发

按[部署指南](docs/operations.md)配置 Docker Compose、HTTPS、平台账号、Linux 用户和设备公钥。一个实例占用一个 SSH 端口。客户端私钥留在客户端。平台管理账号仅供网关初始化和管理员维护。每次开机都会检查用户并按固定 UID/GID 恢复持久化主目录。

Rust workspace 包含 `cannlab-core`、`cannlab`、`cannlab-server` 和 `cannlab-runner`。网关通过 HTTPS 和 WSS 上的 SSH 访问平台，向 Linux amd64 或 arm64 实例部署静态 Runner。实例无需安装 Slurm、Python 或常驻网络服务。CLI 调用系统 OpenSSH。`lab` 是 Compose 的管理脚本。

```sh
cargo fmt --all --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
docker compose build
```

服务端和 Runner 需在 Unix 上构建，Windows 只编译 `cargo build --locked --release -p cannlab`。Runner 集成测试需在一次性 Linux 容器中执行。将对应架构的静态 Runner 挂载到 `/usr/local/bin/runner` 后运行 `sh tests/runner.sh`，不要直接在宿主机执行该测试。
