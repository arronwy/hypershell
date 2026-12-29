# Hypershell 实现架构

CLI 和 Python SDK 共用 Policy v1、Core 和协议。应用入口根据构建目标注入本机后端，Core 根据已注入后端的能力选择、准备和编排任务。

| Crate | 边界 |
|---|---|
| `hypershell-exec-rules` | 跨平台的命令参数匹配、规则优先级和准入判定 |
| `hypershell-policy` | 严格 TOML Schema、规范化声明、结构化诊断和 `document_hash` |
| `hypershell-core` | 策略注册、Job 收紧、统一后端接口、选择和门禁、有效策略摘要、任务与协议 |
| `hypershell-gateway` | 受管代理、策略求值、DNS 地址固定、TLS 处理和审计 |
| `hypershell-backend-linux` | Linux 凭证与能力探测、namespace、挂载、Landlock、seccomp、cgroup、Python Worker 和回收 |
| `hypershell-backend-macos` | Seatbelt 探测、规则和启动 helper、进程组回收 |
| `hypershell-backend-windows` | MXC 进程容器策略、PSEC 网络隔离与每任务独立的 Rust 代理监听端口、Job Object 监管与清理（独立 cargo workspace，因 MXC SDK 为 git 依赖） |
| `hypershell` | 共享命令和 stdio 服务。通过目标平台依赖装配本机后端 |

Linux 通过桥接源端口识别任务，Windows MXC 通过独立监听端口识别任务。Rust 网关保存 Tokio 运行时句柄，在该运行时注册套接字并启动监听任务，控制器负责停止监听。每个监听器最多并发处理 16 条连接，进程上限为 256。详见[网关生命周期](../crates/hypershell-gateway/README.md)。

![Hypershell 实现架构](architecture.svg)

Core 对真实命令任务先按已选 profile 检查提交的参数，再检查后端标识、最低隔离边界和必需控制。后端负责检查实际凭证和资源，将策略翻译为本机启动计划。Core 获得抽象准备句柄、能力报告和有效策略投影。准备句柄持有本机资源，只能由创建它的后端启动或释放。Core 计算摘要并编排等待、取消与结果回收。任务报告区分准备成功、实际安装和载荷启动。

Linux Process 是本阶段的普通用户执行主线。macOS 能独立探测 Seatbelt，并报告私有 namespace 等要求的支持缺口。用户声明无法由所选后端落实时，执行在启动前失败。MicroVM 名称可用于 Schema 校验和最低边界要求。

构建和验证命令见 [部署准备](deployment.md)。策略字段见 [Policy v1](policy.md)，IPC 见 [协议](protocol.md)。macOS 后续工作列在 [macOS 支持缺项](macos-support-gaps.md)。

## Rust 源码集成迁移

`hypershell-core` 和 `hypershell-backend-linux` 通过源码集成，均设为 `publish = false`。本次 Rust 接口迁移涉及直接调用这两个 crate 的代码，CLI、Python SDK 和 stdio 协议调用方式保持原样。

### 从 `ExecutionBackend` 迁移到 `Runtime`

旧调用通过 `ExecutionBackend` trait 使用准备、执行、等待和终止方法。

```rust
use hypershell_core::execution::{
    ExecutionBackend, ExecutionError, JobHandle, JobResult, JobSpec, Runtime, TerminationReason,
};
use std::time::Duration;

pub fn start(runtime: &dyn ExecutionBackend, job: &JobSpec) -> Result<JobHandle, ExecutionError> {
    ExecutionBackend::execute(runtime, ExecutionBackend::prepare(runtime, job)?)
}

pub fn cancel_and_wait(runtime: &Runtime, job: &JobHandle) -> Result<JobResult, ExecutionError> {
    ExecutionBackend::terminate(runtime, job.id(), TerminationReason::Killed)?;
    ExecutionBackend::wait(runtime, job, Duration::from_secs(5))
}
```

改用 `Runtime` 固有方法。保存 trait 对象的调用方可使用 `&Runtime`，或在共享所有权时使用 `Arc<Runtime>`。

```rust
use hypershell_core::execution::{
    ExecutionError, JobHandle, JobResult, JobSpec, Runtime, TerminationReason,
};
use std::time::Duration;

pub fn start(runtime: &Runtime, job: &JobSpec) -> Result<JobHandle, ExecutionError> {
    runtime.execute(runtime.prepare(job)?)
}

pub fn cancel_and_wait(runtime: &Runtime, job: &JobHandle) -> Result<JobResult, ExecutionError> {
    runtime.terminate(job.id(), TerminationReason::Killed)?;
    runtime.wait(job, Duration::from_secs(5))
}
```

`prepare` 借用 `JobSpec`，`execute` 消费返回的准备句柄，且由创建该句柄的 `Runtime` 执行。`wait` 借用运行句柄，其等待预算独立于任务执行期限。需要自定义执行后端时仍通过 Core 的 `Backend` 和 `PreparedTask` 接口接入。

### 从 `LaunchControl` 和 `LaunchStopReason` 迁移到 `TaskControl` 和 `TaskStop`

旧启动器调用方传入 `Arc<LaunchControl>`，以整型 Unix 信号和 `LaunchStopReason` 控制任务。

```rust
use hypershell_backend_linux::enforcement::{
    LaunchControl, LaunchError, LaunchOutcome, LaunchPlan, LaunchStopReason, Launcher,
};
use std::{sync::Arc, time::Duration};

pub fn control() -> Arc<LaunchControl> {
    Arc::new(LaunchControl::new(Some(Duration::from_secs(5)), None))
}

pub fn run(
    launcher: &Launcher,
    plan: LaunchPlan,
    control: &Arc<LaunchControl>,
) -> Result<LaunchOutcome, LaunchError> {
    launcher.execute_controlled(plan, Arc::clone(control))
}

pub fn interrupt(control: &LaunchControl) -> std::io::Result<()> {
    control.request_signal(libc::SIGINT)
}

pub fn revoke(control: &LaunchControl) {
    control.request_stop(LaunchStopReason::Revoked);
}
```

新调用方为每个任务创建一份 Core `TaskControl`。以下用同一份构建 `LaunchPlan` 的策略快照解析旧调用中未指定的输出预算。

```rust
use hypershell_backend_linux::enforcement::{LaunchError, LaunchOutcome, LaunchPlan, Launcher};
use hypershell_core::{
    backend::{TaskControl, TaskSignal, TaskStop},
    execution::DEFAULT_MAX_OUTPUT_BYTES,
    policy::PolicySnapshot,
};
use std::{sync::Arc, time::Duration};

pub fn control(snapshot: &PolicySnapshot) -> Result<Arc<TaskControl>, LaunchError> {
    let limit = snapshot.limits().max_output_bytes().unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
    let limit = usize::try_from(limit)
        .map_err(|_| LaunchError::InvalidPlan("output budget exceeds address space".into()))?;
    Ok(Arc::new(TaskControl::new(Some(Duration::from_secs(5)), limit, false)))
}

pub fn run(
    launcher: &Launcher,
    plan: LaunchPlan,
    control: &Arc<TaskControl>,
) -> Result<LaunchOutcome, LaunchError> {
    launcher.execute_controlled(plan, Arc::clone(control))
}

pub fn interrupt(control: &TaskControl) {
    control.request_signal(TaskSignal::Interrupt);
}

pub fn revoke(control: &TaskControl) {
    control.request_stop(TaskStop::Revoked);
}
```

- `execute_controlled` 消费 `LaunchPlan` 和传入的一个 `Arc<TaskControl>`。调用方可保留克隆用于并发取消、排队发送信号或读取已确认启动的 PID。最终运行耗时读取 `LaunchOutcome.elapsed`。运行中没有与 `LaunchControl::elapsed()` 等价的入口。调用方可以从观测到 `started_pid()` 返回 PID 时开始计时，读数从观测时刻起算。
- `TaskControl::new(timeout, output_limit, interactive_stdio)` 要求显式传入字节上限和交互标记。旧构造的 `None` 和旧 `Default` 使用策略上限，无策略上限时使用 16 MiB。迁移显式 `u64` 上限时，与策略值取较小者后转为 `usize`。`timeout = None` 仍由策略和资源预算决定期限。示例使用非交互配置，PTY 继续由 Linux 启动计划准备。直接继承 stdio 的调用仍使用 `Launcher::execute(plan)`。
- `TaskStop::Killed` 和 `TaskStop::Revoked` 对应原有两种停止原因。首个停止原因生效。`TaskSignal::{Interrupt, Terminate, WindowChanged}` 分别对应 `SIGINT`、`SIGTERM`、`SIGWINCH`。类型化请求返回 `()`。如果调用方仍接收整数信号，由调用方转换并拒绝其他值。
