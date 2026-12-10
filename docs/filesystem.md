# 文件系统后端

## 当前状态

Linux 的 `filesystem::prepare` 直接分派 plain/scratch；没有 PlainBackend/WorkspaceBackend 类型。workspace 策略值仍返回 Unsupported。plain/scratch 管理目录来源与生命周期；Linux 的隔离机制统一为 user/mount namespace，并按 `landlock=auto|required|off` 选择附加限制。macOS 当前仅支持其 Seatbelt scratch/private 组合，不继承下文 Linux namespace 保证。两平台副本与逐文件 commit/discard 的设计、独占前提及部分恢复语义尚未实现。

## 接口与 plain

`filesystem::prepare` 在不受限制的父进程中生成 `PreparedFilesystem`，保存有效只读/可写授权根和工作根。字段私有，只提供 getter；准备成功不是已安装隔离的证明。`LaunchPlan::compile_enforcement` 调用后端，再固定授权对象、构建 namespace 挂载计划、按模式构建可选的 Landlock ruleset；子进程仍须完成安装和 ready/go 握手。namespace 不能建立时拒绝执行，不回退为仅有 Landlock 的路径。

plain 保留 snapshot 的原始路径与目录所有权，不创建或删除调用方工作目录。`fs.backend="workspace"` 留作占位，执行明确返回 `Unsupported`。scratch/private tmp 已接入目录生命周期与隔离计划。

## scratch 生命周期

CompileContext 的 `job_scratch` 作为规范化 `job_scratch_root` 保存在不可变 snapshot 并纳入 hash。调用方为每个并行任务选择不同的、尚不存在的目录，父目录必须存在。ScratchBackend 只独占 mkdir(0700)，已存在的文件、目录或 symlink 一律拒绝且不接管/删除。相同 snapshot 可以在上次清理完成后顺序重用；并行准备同一路径拒绝。

scratch 的普通 writable 授权必须位于任务根内，readonly 系统路径按策略保留。设备由独立的设备视图提供。默认 cwd 是 scratch 根。准备后的计划拥有目录 lease：未提交或编译失败时删除；fork 后标记 Active，只有进程树确认回收后才允许显式清理。回收失败保留目录并报告错误，不在后代仍可能运行时递归删除。

隔离计划对 scratch 内授权从 lease 固定的根 FD 相对打开，不按可替换的完整名字重新绑定。删除同样以 parent/root FD 与 dev/ino/uid 校验为基础，迭代遍历并用 unlinkat 删除，不跟随 symlink、不 chmod 普通文件，不递归越过设备/owner 边界。根重命名或替换会报告错误且保留替换目标。需要恢复目录的属主权限时，优先用 `fchmodat2(AT_EMPTY_PATH)` 操作已固定的目录。缺少该接口时，启动器通过同一描述符恢复权限。权限拒绝或恢复失败会报告清理失败。

## private tmp

`tmp=private` 在任务根下创建 `tmp`（0700），三个环境变量 `TMPDIR`/`TMP`/`TEMP` 在合并调用方环境后强制指向该目录。两种后端都要求该路径已被 snapshot 的 writable 授权覆盖，准备过程不额外增加授权。plain/private 同样持有独占任务根，但默认 cwd 仍是宿主 workspace，退出后保留 workspace。

private tmp 仍不把硬编码 `/tmp` 重定向；载荷应使用上述环境变量。宿主 `/tmp`、`/var/tmp`、`/dev/shm` 根及其祖先的 readonly/writable 宽授权被拒绝，包含 canonical symlink 别名；显式授权的 workspace 子树保持原有权限，即使位于 `/tmp` 下。namespace 只暴露授权对象及必要的空路径骨架，未授权宿主临时文件在新根下不可达。private tmp 的对象 FD 与身份也会固定，路径置换不重新授权到替换目标。`landlock="off"` 不改变这些基础限制。

## namespace 文件系统视图

子进程建立独立 user/mount namespace，在空根中挂载固定的授权对象，切换根并断开旧根。只读授权用只读挂载实现，可写授权保留受允许对象的写入能力；空目录骨架不授予宿主同名目录的内容访问权。目录授权覆盖其内容，宿主侧修改仍可通过这些共享对象被载荷观察到，这不是文件系统快照。

基础边界同时依赖挂载权限、放弃 capabilities、`no_new_privs`、seccomp 和执行前关闭外部文件描述符。实现拒绝无法安全表达的 grant，不允许依靠可选 Landlock 补救 namespace 漏出的路径。完整安装步骤与限制见 [enforcement](enforcement.md)。

普通授权使用规范绝对路径和固定的来源对象，不支持挂入整个宿主根。可信 profile 的 `filesystem.read_only` 可以声明普通文件或目录。单个文件只暴露该文件，目录授权递归覆盖安装时选定的可见子挂载。未获授权的路径仍不可见。可写授权继续拒绝 `/proc`、`/sys`、`/dev` 和内核伪文件系统来源。

只读授权可以读取符合视图要求的 procfs，以及 sysfs、cgroup 和 cgroup2 上的对象。debugfs 和 tracefs 属于内核调试接口，读取可能公开内核诊断信息或消耗跟踪数据。直接授权和通过父目录包含这两类子挂载都会使准备失败。普通授权也拒绝 nsfs、mqueue、sockfs、pipefs、anon_inode 和 devpts。securityfs、selinuxfs、efivarfs 和 bpf 上符合类型条件的对象可以显式只读授权，仍受内核权限和系统调用策略约束。应按业务需要单独授权，避免随父目录暴露安全状态、固件信息或内核对象。

运行时复核子挂载的路径、对象和挂载属性，并递归设置 `RDONLY|NOSUID|NODEV`。只读挂载不清除来源已有的限制，也不改变启动器的挂载。挂载进入私有 namespace 后不会接收外部新挂载。单个只读绑定保留来源的实时内容和内核权限。这些保护约束文件写入及元数据修改，设备操作和特殊内核接口还有各自的语义。

可信 profile 可显式只读授权 `/dev` 下的普通文件或目录，仍需通过设备视图冲突检查。设备节点使用独立的设备规则。私有 PID 视图有自己的 `/proc`，不能同时挂入启动器的 procfs。继承外层 `/proc` 时保留已有屏蔽。命名空间句柄、消息队列、终端和其他非普通文件对象不能用只读挂载代替其专用访问控制。校验或安装失败会拒绝启动。普通授权共用 245 个挂入对象的计划上限。

原生统计文件可用 `filesystem.read_only` 按业务读取路径逐个授权。部署方应确认外层该路径已经指向所需统计文件。绑定保留同一个原生文件的实时内容。

### 嵌套授权和路径校验

嵌套授权按父路径优先挂载，后续目标必须在已挂载父对象内真实存在且不经过符号链接。目标缺失或变化会使安装失败。namespace 的 staging 使用自有且权限精确为 0700 的空目录，释放时校验对象身份并非递归删除。它与任务 scratch 是不同的资源。不支持 real/effective UID 或 GID 不同的 setuid 包装启动。删除 owner 权限位的异常 umask 也会使 staging 准备失败。

普通单文件只读授权允许路径经过父目录的普通符号链接。Linux 固定解析后的文件，在声明路径安装单文件只读挂载。读取这个文件无需授权其父目录或相邻文件。目录拒绝、设备和进程视图的边界继续生效。Job 显式收紧只读路径时，解析后的源文件仍须有精确的只读授权。

显式声明的末组件链接，其最终目标必须是有效策略独立授权的目录或普通文件。链接路径及其祖先必须位于私有根的骨架上，同权限的别名通常在骨架上合成为链接。只读别名的目标受可写授权覆盖，或目标目录下有可写挂载时，Linux 在安装目录拒绝后克隆目标视图，将克隆设为递归只读，并禁止在该挂载内跟随符号链接。指向只读目标的可写别名会拒绝准备。宿主目录保持不变。配置语义见 [路径授权与符号链接](policy.md#路径授权与符号链接)。

Linux v1 中，授权树内的目录拒绝通过任务私有 mount namespace 遮蔽该目录及其子树。整个 grant 落入拒绝子树时，该 grant 不会暴露。准备阶段解析 `deny` 的符号链接。访问时由内核继续解析链接，最终到达哪个授权路径就受该路径约束。硬链接、副本、bind 别名及同一来源的其他 grant 路径按各自声明处理。Runtime 不枚举拒绝子树的文件，也不要求该文件系统不可变。必要的祖先目录可通过同路径私有挂载固定，任务对这些挂载点的重命名可能受限。文件级拒绝不受支持。准备时不存在的目标警告后跳过，运行期间出现的新目录不会触发重新安装。详见 [Policy v1](policy.md#目录拒绝规则)。

## Linux 设备视图

`allow` 创建私有 `/dev`，提供 `null`、`zero`、`full`、`random`、`urandom` 和 `tty`。Runtime 创建私有 devpts，`ptmx` 指向该实例的 `pts/ptmx`，并建立 `shm` 目录。 `fd`、`stdin`、`stdout`、`stderr` 和 `core` 指向对应的 `/proc` 路径。任务视图没有 `/proc` 时，这些链接会悬空。交互任务的 `console` 引用该任务自己的 PTY。非交互任务沿用启动器的会话。如果继承到控制终端，且设备视图提供 `/dev/tty`，任务可以尝试重新打开该终端，实际访问仍受权限和系统调用规则约束。

`all` 通常将启动器所见的 `/dev` 主挂载克隆为只读视图。若宿主布局无法在克隆上安全覆盖，例如目标为符号链接，Runtime 可以建立私有设备视图并单独绑定允许的宿主对象。普通文件保持只读，获准设备的实际 I/O 仍取决于设备和系统权限。

- `ipc_scope = "private"` 提供私有 `/dev/shm` tmpfs，并遮盖 `/dev/mqueue`。队列路径的遮盖仅影响该挂载入口。
- `ipc_scope = "inherit"` 沿用启动器挂载视图中的 `/dev/shm` tmpfs 和 `/dev/mqueue`，保留源挂载的访问属性。继承的队列挂载可能来自另一个 IPC namespace。私有临时目录要求优先于宿主共享内存的继承。
- `/dev/pts` 和 `/dev/ptmx` 始终使用任务私有 devpts。Runtime 遮盖宿主控制台、虚拟终端、`/dev/hugepages` 和其他宿主子挂载，并在准备报告中记录。串口不属于虚拟终端遮盖范围。可选子挂载缺失时继续准备，无法可靠遮盖或替换时拒绝启动。

`deny` 只在 `devices_allow` 非空时创建私有路径骨架，并装入列表中的精确设备。设备节点与普通路径授权分别安装。 `devices_allow` 中的设备验证以固定对象为准，类型须为字符或块设备。限额、终端租约和系统访问控制继续作用于实际设备访问。 [Policy v1 设备配置](policy.md#设备视图)

## macOS scratch 清理

macOS 在准备阶段固定新建 scratch 的父目录和根目录 FD，并记录 dev/ino/uid。进程组停止后，清理通过固定父 FD 遍历和 unlinkat，使用堆栈处理深层目录；仅对同设备、同 owner 的已核验目录恢复必要的 owner 权限，恢复时不跟随符号链接，重新打开后再次校验身份。普通文件及链接只删除目录项，不修改其内容或权限。根或子目录身份变化、跨设备/owner 边界及系统调用失败继续报告清理错误。

这只修复任务改变自有目录权限后的清理行为，不扩大 macOS 的进程组清理范围；另建 session 的后代、运行时异常死亡和恶意的外部同 UID 进程仍不在完整回收保证内。
