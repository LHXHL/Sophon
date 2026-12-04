# Agent 与 Task Profile 配置

本目录是 Agent 和 Task Profile 的唯一配置来源。

- `system/`：平台系统 Agent，例如主 Agent、Planner、Worker、漏洞审核和漏洞编写。
- `profiles/`：内置任务模板。
- `custom/`：用户创建的角色。
- `_disabled/`：通过平台停用或删除的角色归档。
- `.history/`：平台保存 Prompt 前生成的历史版本。

平台修改 Agent 时直接原子写入 YAML，不需要重新编译或修改数据库。数据库只保留会话角色 ID、兼容缓存和修改审计。

## 系统 Agent

```yaml
schema_version: 1
id: system-main-agent
kind: system_agent
name: 主 Agent
description: 平台默认主 Agent
icon: "M"
prompt: |
  你是 Sophon 授权渗透测试系统的主 Agent。
enabled: true
mandatory: true
editable: true
disableable: false
skills: []
```

系统 Agent 的 `id` 必须稳定。会话 `agent_role_id` 会长期引用该值。

运行模式 Prompt 也保存在系统 Agent YAML 中：

```yaml
runtime_prompts:
  fast: |-
    主 Agent Fast 模式指令。
  coordinated: |-
    主 Agent 协调模式指令。
  untrusted_context: |-
    外部数据安全约束。
```

Planner/Worker 可使用 `read_only`、`read_write`、`execute` 和 `generic` 等运行时键。

## Task Profile

```yaml
schema_version: 1
id: role-example
kind: task_profile
name: 示例任务模板
description: 领域方法参考
icon: "T"
user_prompt: |
  适用场景：说明该模板适用的任务类型。
  方法建议：给出值得优先检查的方向。
enabled: true
editable: true
disableable: true
skills:
  - attack-surface-recon
```

Task Profile 只提供方法参考，不改变 Agent 身份、工具权限、执行模式或授权范围。

## 字段

- `schema_version`：当前固定为 `1`。
- `id`：稳定且唯一的 Agent ID。
- `kind`：`system_agent` 或 `task_profile`。
- `name`：展示名称，不区分大小写，不能重复。
- `description`：简短说明。
- `prompt` / `user_prompt`：Agent 行为或领域方法，两者只使用一个。
- `icon`：展示图标。
- `skills`：推荐方法包，不构成权限白名单。
- `enabled`：是否启用。
- `mandatory`：是否必须启用。
- `editable`：是否允许平台修改。
- `disableable`：是否允许停用。
- `runtime_prompts`：由平台按当前模式选择注入的运行时 Prompt。

## 兼容与回退

- 首次升级时，数据库中的已有角色会导出到 `custom/` 或 `system/`，并保留原角色 ID。
- YAML 已存在时不会被迁移逻辑覆盖。
- YAML 损坏时平台会记录错误，并在过渡期回退数据库缓存。
- 平台保存前会验证 YAML、名称、ID、Prompt 长度、技能和重复项。
- 文件使用原子替换，权限为 `0600`。

不要通过修改数据库来调整 Prompt。需要调整 Agent 时直接修改 YAML 或使用 Agent 管理页面。
