# sshx 契约冻结策略

Agent 生态会惩罚接口漂移。本文是对 v1 schema 冻结范围、以及何时必须升到
`v2` 的公开承诺。

## 冻结的 v1 表面

在同一个主 schema 版本内，变更只能**增量添加**。删除、重命名或改变字段、
flag、退出码、`error_kind` 的含义，都是破坏性变更。

| 表面 | 冻结名称 | 说明 |
| --- | --- | --- |
| 请求 schema | `sshx.request.v1` | `sshx run` 请求信封 |
| Run 结果 schema | `sshx.result.v1` | 单目标 run；兼容命令 JSON 保留原字段 |
| 串口 | `sshx.console.v1` | [设备执行结果](execution-contract.md#设备执行结果)及传输通道、收发字节数和写入状态 |
| Android | `sshx.android.v1` | [设备执行结果](execution-contract.md#设备执行结果)及 ADB 设备和动作专用输出 |
| 计划 schema | `sshx.plan.v1` | 嵌套在原预览中，不替换 `sshx.request.v1` |
| 事件 schema | `sshx.event.v1` | JSONL `run_started` / `target_started` / `target_finished` / `run_finished` |
| 主机清单 | `sshx.hosts.v1` | `--host-list` 以及主机增删改/探测 JSON |
| 密钥 | `sshx.secrets.v1` | `--password-check` / `--password-list` / `--password-set` JSON |
| 审计事件 | `sshx.audit.v1` | 每次非 dry-run 调用一条 JSONL |
| 审计查询 | `sshx.audit.query.v1` | `sshx audit query/export --json` |
| 文本解剖 | `sshx.text.v1` | `sshx text --json`；帮助文档为 `sshx.text.help.v1` |
| 退出码 | `0`、`1..254`、`255` | 远端状态 vs sshx 层失败 |
| JSON sshx 失败 | `exit_code: -1` | 与远端 `exit 255` 可区分 |
| `error_kind` | `timeout`、`auth`、`host_key`、`connect`、`blocked`、`exit_missing`、`config`、`error`，加上 SQL/apply 扩展 | 按此字段分支，不要解析散文 |
| JSONL 事件类型 | `run_started`、`target_started`、`target_finished`、`run_finished` | |

某次已发布次版本 `sshx --help` 里列出的 CLI flag，在该主版本线剩余时间内
保持有效。可以新增 flag，但不能给已有调用形状引入新的必填 flag。

## 兼容策略

- v1 文档随时可以出现新字段。Agent 必须忽略未知字段。
- 破坏性变更需要新 schema（如 `sshx.result.v2`），并提供 N-1 支持窗口：
  新 schema 发布后，直到再下一个 sshx 主版本之前，旧 schema 仍要发出或接受。
- `--json` 的 stdout 必须是机器文档。人类日志走 stderr。
- MCP 为选定的 CLI 操作提供工具，并原样返回其 JSON。Docker 动作及 `file verify` 通过 CLI 调用。[MCP 工具清单](mcp.md#工具)

### 文件内容核验

`sshx file verify` 经 SFTP 读取一个普通文件，结果在 JSON 顶层返回 `file_state`。两个对比参数均省略时采集当前摘要。需要对比时，同时传入 64 位十六进制的 `--before-sha256` 与 `--after-sha256`，在结果中对应 `before_sha256` 和 `expected_sha256`。读到可靠摘要时返回 `observed_sha256`。

| `file_state` | 观察结果 | 进程退出码 |
| --- | --- | --- |
| `observed` | 已采集摘要，未请求比较 | 0 |
| `new` | 匹配预期新内容，包括前后摘要相同的情形 | 0 |
| `old` | 只匹配旧内容 | 255，`verification_failed` |
| `diverged` | 与两个摘要均不相符 | 255，`verification_failed` |
| `unreadable` | 无法取得可靠摘要 | 255，原因见 `error_kind` |

`verified=true` 要求摘要与预期新内容匹配。只采集基线可以成功并返回 `verified=false`。`unreadable` 时可按 `error_kind` 区分 `not_found`、`permission_denied`、`not_regular`（如最终路径是符号链接）、`file_changed`、其他 `remote_io`、`timeout` 和 `cancelled`。

`change_state=unchanged` 描述核验调用自身。SFTP 读取可能无法察觉大小、修改时间都相同的并发改写。摘要只描述读到的字节，无法确定谁写过文件或此前某次发布是否发生。原发布操作保留自己的完成状态。[SFTP 核验示例](sftp.md#独立核验已发布的文件)

### RouterOS 脚本属性核验

`sshx ros ... verify` 在支持 JSON 序列化的 RouterOS 7 设备上按确切名称读取一个 `/system/script` 对象的元数据，名称区分大小写。设置 `--object=system-script` 与 `--name`。采集基线时用 `--properties` 从 `comment`、`policy`、`dont-require-permissions` 中选取属性。做比较时传入 `--before`、`--after` 两个 JSON 对象，两者键名必须一致，值均为字符串，所用的键就是比较范围。`policy` 按集合比对并排序输出，布尔属性的规范值为字符串 `"yes"` 和 `"no"`。

执行结果使用 `roswire.verify.v1`，由 `object_type`、`object_name`、`properties` 描述请求。匹配到唯一对象时，`object_id` 记录设备上的 `.id`，`observed_properties` 返回所选属性的当前值。`before_properties` 和 `expected_properties` 分别记录两组比较输入。比对发生在规范化之后、输出脱敏之前。若某段注释显示为脱敏值，后续比较应从原始记录取得旧值。

| `object_state` | 观察结果 | 进程退出码 |
| --- | --- | --- |
| `observed` | 已读取选定属性的基线 | 0 |
| `new` | 所选属性全部匹配预期值，包括旧值和预期值相同的情形 | 0 |
| `old` | 所选属性全部匹配旧值，且与预期值有差异 | 255，`verification_failed` |
| `diverged` | 当前属性组合与两组值均不匹配 | 255，`verification_failed` |
| `unreadable` | 无法取得可靠的唯一对象观察 | 255，见 `error_kind` |

对象缺失、同名匹配不唯一、读取被拒分别对应 `not_found`、`ambiguous_target`、`permission_denied`，协议或传输故障有各自的错误类型。`--dry-run --json` 在本地输出 `roswire.verify.plan.v1` 预览。核验不读取脚本源码，`change_state=unchanged` 描述本次调用。核验审计使用独立执行 ID，属性值证据记录为摘要，原变更的完成状态保留。当前属性匹配不能判定是哪次写入造成。

### Docker 服务核验

`sshx docker verify` 为指定服务生成新的观察和审计事件，核对容器镜像配置摘要与调用方提供的不可变 `--image-id`。原部署保留自己的 `execution_id` 和 `completion`。

| `docker.outcome` 字段 | 含义 |
| --- | --- |
| `runtime_image_status` | 所有容器使用同一镜像时为 `match` 或 `mismatch`，出现多个不同摘要为 `mixed`，确认没有容器为 `missing`，无法读到可靠的镜像证据为 `unknown`。 |
| `health`、`deploy_verified` | 所有容器的镜像匹配且服务为 `healthy` 或 `running` 时核验成功。`running` 表示至少一个运行容器没有健康检查。 |
| `application_readiness` | `not_probed`。调用方可自行探测业务是否就绪。 |
| `compose_image_status` | 将项目默认解析的镜像引用与请求标签比较，结果为 `match` 或 `mismatch`。引用无法解析时为 `unresolved`，无法取得可靠证据时为 `unknown`。此项独立于运行态核验。 |

部署时用过 `--image-var`，核验时也传入同一选项以查找服务。检查默认引用时单独运行 Compose，去掉本次临时覆盖。

## 增量执行加固

[计划、结果与安全重试](execution-contract.md) 定义 `--expect-plan`、
标量风险与副作用、执行身份/指纹、可空执行观测、验证、期限和重试判断。
这些字段不重定义既有 `intent`、`changed`、`force`、completion 或退出状态。
新增 `plan_mismatch`、`plan_unresolved`、`cancelled`、`verification_failed`
类别遵循增量策略；应解析类别，而非错误散文。

不要假设历史 JSON 都有 schema tag 或相同信封。run、apply、SQL、探测、
兼容命令与文件操作保留各自领域 payload；共享元数据是增量，不是替换结果对象。
JSONL 事件名称保持不变。

## 1.0 证据门槛

1.0 不是日期，也不是整列打勾；每项门槛必须有证据：

| 门槛 | 证据与剩余边界 |
| --- | --- |
| CLI/MCP 契约一致 | `internal/app/mcp_test.go`、`tests/e2e/mcp_e2e_test.go`；损坏流与关闭需要专门测试 |
| Windows 正确性 | 原生 CI 而非交叉编译；POSIX 权限、login 与 signal 不等于 Windows 保证 |
| Secret backend 生命周期 | `internal/keyringstore` 加隔离原生钥匙链测试；e2e backend 不证明原生集成 |
| 冻结 JSON/JSONL 与退出码 | 契约 fixture 与编译后二进制测试；历史信封必须仍可消费 |
| 变更/恢复证据 | 真实文件/SQL 状态与备份校验；模拟行数不证明引擎事务 |

具体测试路径与外部前提见[验收矩阵](../roadmap.md#issue-71-execution-hardening-evidence)。
文件中存在测试不等于所有平台都执行过。

在 1.0 之前，次版本仍可增加一级能力，但不得破坏本文冻结的名称。
