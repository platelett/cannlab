# 项目、环境与交互式分配

## 先确认权限

管理员为同一实例的每位用户分配独立的 Linux 身份。指定同一个用户名的多把 Key 可共享该用户的工作区、环境与作业视图。需要严格区分视图时请避免给普通用户发放通配授权。`jobs` 与 `read` 可提交任务及上传文件。按需开机还需 `start,stop`。交互式分配还需 `ssh`，使用的公钥要绑定到提交分配的那把 Key。

```sh
cannlab queue my-lab
cannlab ssh my-lab --user alice
cannlab alloc my-lab --user alice --time 15m
cannlab keepalive my-lab --time 20m
```

实例关机时普通 SSH 不会触发开机。`alloc` 等待调度后使用 OpenSSH 建立独占 NPU 终端，退出、取消、断线或超时会释放。分配时限包括建连时间。资源已分配但 45 秒内未连接时，控制器会请求取消。`queue` 为无权查看的工作显示 `others`、位置、状态和时限，隐藏 ID、任务名和用户名。历史和日志只显示有权查看的作业。

普通终端不重置空闲计时器。剩余 60 秒内，普通 PTY 收到提示。连接可能在关机时中断，提前保存文件。`keepalive` 需要 `jobs,start,stop`，仅对调度器已启动的节点生效，设置距现在最多 4 小时的保活截止时间，后一次覆盖前一次。计入自动开机区间，未独立分摊为作业卡时。手动启动的节点仍需手动关闭。

## 用本地目录提交

在一个专门的项目目录中执行以下命令。请先审查目录内容，确认其中没有需要保留在本机的文件。

```sh
cannlab init
mkdir -p src
printf 'print("hello")\n' > src/main.py
printf 'mkdir -p results\npython3 src/main.py > results/run.txt\n' > train.sh
cannlab sync my-lab --user alice
cannlab submit my-lab train.sh --user alice --time 10m
cannlab logs my-lab 42 -f
cannlab pull my-lab 42 --to run-42
cannlab rerun my-lab 42
```

把 42 改为实际 ID。首次 `init` 写入 `cannlab.toml`，不会覆盖已有文件。项目根目录下的 `run`、`submit` 和 `alloc` 自动同步。也可以传 `--workspace DIR` 或 `--snapshot HASH`。未提交到 Git 的修改也会进入快照。`rerun` 用原快照、脚本和版本化环境再次排队，要求原用户仍在授权范围内。旧版作业和交互式分配不可重跑。数据集、外部服务和绝对路径指向的文件不包含在快照中。

```toml
[workspace]
exclude = ["data/", "models/", "results/"]

[environment]
name = "training"

[outputs]
include = ["results/", "report.txt"]
```

- 扫描遵循 `.gitignore`、`.cannlabignore` 和 `workspace.exclude`，跳过隐藏项、软链接、常见密钥文件及构建目录。排除规则不能检测所有凭证。空目录不上传。
- 输入与输出各限 3000 个文件和 64 MiB，按 384 KiB 分块。输出使用相对路径，可指定文件或目录，末尾 `/**` 等同于整个目录。远端目录位于 `~/.cannlab/jobs/<运行编号>`。`pull` 写入新目录。
- 源码和结果保存在网关的 `/auth/objects`，按平台账号、实例 ID 和 Linux 用户分区。工作区、依赖和历史不会自动回收。大型模型和训练集请使用持久盘。备份时一并保存对象目录。
- 实例断电、网络异常和程序退出都有可能让未完成的输出无法回收。检查作业状态和日志。关机并不会丢失网关已回收的结果。

## 环境定义

```sh
cannlab env create my-lab training --file environment.toml --user alice
cannlab env list my-lab --user alice
cannlab run my-lab --user alice --env training -- python3 -V
cannlab alloc my-lab --user alice --env training --time 30m
cannlab env remove my-lab training --user alice
```

以下示例适用于拥有匹配锁文件的 ARM64 Linux 项目。按需省略 `pixi` 或 `uv`，路径相对于环境定义文件。应用环境前，请先在兼容平台确认软件版本、驱动和算子包匹配。

```toml
platform = "linux-aarch64"
pixi = "pixi.lock"
environment = "default"
uv = "uv.lock"
abi = "cp312"
```

也可只提供已确定的 wheel，例如在系统 Python 上创建一个最小 uv 虚拟环境。

```toml
platform = "linux-aarch64"
venv = true
[[packages]]
url = "https://files.pythonhosted.org/packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/six-1.17.0-py2.py3-none-any.whl"
sha256 = "4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274"
```

`--shared` 允许拥有 `users` 和全用户授权的管理员共享同一实例上的环境定义。个人同名定义优先。不同用户复用网关软件包缓存，实例上的安装目录按用户隔离，避免互相修改环境。项目可通过 `environment.name` 引用已有环境。

支持 `linux-aarch64` 和 `linux-64`。请提供单一目标环境的 Pixi v7 锁文件和带有匹配 wheel 的 uv 锁文件。工具读取选定平台的 URL 和 SHA-256，支持 conda-forge、华为 Ascend 仓库及 PyPI 文件源。网关在请求开机前校验所需的公共包。公开包缓存相同内容只存一次，单包最大 4 GiB。实例目标已存在且哈希正确的文件跳过传输。华为 CANN 包在实例上先尝试直连，失败则与其他缺失对象一起由网关通过 SSH 传输 tar.zst。所有解包和安装都以普通用户身份执行。

Pixi 0.87.0 用重写成本地路径的锁文件执行 `install --frozen`。uv 0.14.0 用选定的解释器创建虚拟环境并离线安装锁定 wheel。可执行文件按平台从已固定版本和 SHA-256 的上游发布包获取。这里不运行项目级 Pixi 任务、任意激活钩子或源码构建。uv 的导入器只支持简单单平台锁文件，未实现完整的依赖标记、extras、可编辑依赖和跨平台解析。对含多个互斥版本或特殊编译依赖的环境，请显式列出已验证的目标 wheel。若实例已运行，同步和安装仍占用开机时间。

## 设备控制与升级

需要独立 tmpfs `/dev`、Linux POSIX ACL 和受支持的设备权限布局。Runner 在每次初始化时检查设备，针对托管用户主组添加限制，只给当前作业添加临时补充组。发现不兼容的权限、外部 ACL 或非预期挂载时拒绝初始化。作业结束后收回临时组权限。普通会话的 `npu-smi info` 读取由低权限进程每约 4 秒采样的摘要，不接受修改设备配置的命令。实例要提供 `/usr/local/bin/npu-smi` 和 `/usr/bin/timeout`。管理员入口仍具有平台原生权限，仅限本机维护。

这是受信任团队的资源调度方案。用户仍共享 Linux 内核、CPU、驱动和回环网络。请勿使用它承载互不信任的租户。升级和回滚前关闭计算实例，避免留存旧的设备文件描述符。
