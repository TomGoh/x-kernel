# X-Kernel SESIP Level 5 认证对接简报

> 用途：在与外部测评实验室的首次对接会（kickoff）上，向其介绍 X-Kernel 的整体情况、
> 安全能力现状、可作为 SESIP 评估目标（TOE）的范围，以及当前的工程化证据基础。
> 读者：测评实验室（lab）评估师、本项目认证负责人。
> 状态：草稿 v0.1，待与实验室确认 TOE 范围后细化。

---

## 0. 一句话定位

X-Kernel 是一款用 **Rust** 编写的**多架构宏内核**，内置一个类 OP-TEE 的
**可信执行环境（TEE）子系统**，提供安全启动度量（DICE）、可信应用（TA）签名验签、
加密安全存储、密码服务与随机数生成等安全功能。本次拟以其安全相关子集为对象，
申请 GlobalPlatform **SESIP Level 5** 认证。

---

## 1. 关键事实速览（供实验室快速建立印象）

| 维度 | 现状 |
|------|------|
| 语言 | Rust（`no_std`，内核态），少量汇编与 C FFI |
| 代码规模 | 约 **192,000** 行 Rust，**999** 个源文件，**114** 个 workspace crate |
| `unsafe` 使用 | 全仓 **1955** 处 `unsafe`；其中带 `SAFETY:` 论证注释 **144** 处（**覆盖率约 7%，是需重点补齐的差距**） |
| 支持架构 | AArch64、x86_64、RISC-V 64、LoongArch64 |
| 支持平台 | QEMU、海光 CSV 机密计算、麒麟 pKVM 虚拟机、树莓派等 |
| TEE 来源 | 类 OP-TEE 设计（TA 管理、会话、密码服务、安全存储 hash-tree） |
| 密码算法 | AES、SM4、SHA-256、SM3、HMAC（含国密 SM3/SM4） |
| 信任根 | 硬件唯一密钥 HUK（`otp_stubs`）、TA 签名根证书（`tee-ta-sign-root.pem`） |
| 度量与证明 | DICE（Device Identity Composition Engine），见 `docs/Dice.md` |
| 构建/配置 | Kconfig + Makefile（Linux 风格 defconfig/menuconfig），Jenkins CI |
| 许可 | Apache-2.0（见 `LICENSE`/`NOTICE`） |
| 出品方 | KylinSoft Co., Ltd.（麒麟软件） |

> 注：上述代码量、`unsafe` 数量均为**全仓统计**。SESIP 评估实际针对的是 TOE
> 范围内代码，规模会显著小于全仓（见第 5 节）。

---

## 2. 架构总览

X-Kernel 采用模块化子系统设计，顶层目录即为子系统边界：

```
                 ┌─────────────────────────────────────────────┐
   用户态/POSIX  │  posix/  api/  process/  task/  entry/        │
                 ├─────────────────────────────────────────────┤
   内核服务      │  fs/   net/   io/   drivers/                  │
                 ├─────────────────────────────────────────────┤
   核心运行时    │  core/(kruntime …)  mm/  util/                │
                 ├─────────────────────────────────────────────┤
   TEE 子系统    │  tee/(tee_kernel, tee_task_iface, tee_raw_sys)│
                 │  tee_apps/ (示例 TA)                          │
                 ├─────────────────────────────────────────────┤
   架构/平台抽象 │  arch/(karch,kcpu,khal,kipi)  platforms/ boot/│
                 └─────────────────────────────────────────────┘
```

- **多架构抽象**：`arch/khal`（硬件抽象层）、`arch/karch`、`platforms/kplat` 将 CPU、
  中断、电源、控制台等差异收敛，使上层子系统架构无关。
- **TEE 子系统**（`tee/`）：与宏内核同源构建，提供 GlobalPlatform TEE Internal Core API
  风格的能力，是本次认证的核心候选。

详见各子系统下的 `docs/design.md` 与 `docs/security.md`（部分子系统已具备）。

---

## 3. 与 SESIP 相关的安全功能能力清单

下表把 X-Kernel 已实现的能力，**预映射**到 SESIP 方法学的安全功能要求（SFR）类别，
便于实验室判断可声明的安全声明（Security Claims）。**最终映射以 Security Target 为准。**

| SESIP SFR 类别（参考） | X-Kernel 对应实现 | 代码位置 |
|------------------------|-------------------|----------|
| Secure Boot / Verification of Platform Integrity | DICE 度量启动、组件度量链 | `docs/Dice.md`, `scripts/dice-dep.sh` |
| Attestation of Platform Genuineness | DICE 设备身份与证明 | DICE 子系统 |
| Verification of Application Authenticity（TA 验签） | 加载时 TA ELF 签名验证 + 根 CA 校验 | `tee/tee_task_iface/src/tasign.rs`, `certs/tee-ta-sign-root.pem` |
| Secure Encrypted Storage | 安全存储 hash-tree + 文件加密密钥（FEK），HUK 派生密钥 | `tee/tee_kernel/src/tee/fs_htree.rs`, `tee_fs_key_manager.rs`, `tee_ree_fs.rs` |
| Cryptographic Operation | AES/SM4/SHA-256/SM3/HMAC 密码服务 | `tee/tee_kernel/src/tee/tee_svc_cryp.rs`, `tee_svc_cryp2.rs` |
| Cryptographic Random Number Generation | 软件 RNG（可对接硬件熵源） | `tee/tee_kernel/src/tee/rng_software.rs` |
| Cryptographic KeyStore / Key Management | HUK、子密钥派生、SSK/TSK/FEK | `tee_fs_key_manager.rs`, `otp_stubs.rs`（HUK） |
| Software Isolation / Separation | TA 会话隔离、地址空间隔离、内核/TA 边界 | `tee_session.rs`, `user_ta.rs`, `mm/` |
| Software Attacker Resistance | Rust 内存安全（所有权/借用），`unsafe` 边界集中管理 | 全仓 + 各 `security.md` |
| Reliable Time | TEE 时间服务 | `tee/tee_kernel/src/tee/tee_time.rs` |
| Secure Update（如适用） | 待确认（TA 更新/内核更新流程） | 待补充 |
| Audit Log Generation（如适用） | 内核日志框架 | `util/`（日志），需评估是否纳入声明 |

> 国密支持（SM3/SM4）是本产品的一项差异化能力，若目标市场含国内合规要求，可一并说明。

---

## 4. 现有的安全工程化证据（对 SESIP 的 ALC/ADV/ATE 有利）

X-Kernel 已经具备一批可直接复用为评估证据的工程实践：

1. **统一的 Rust 内核编码规范**（`.claude/skills/asterinas-coding-guidelines/`、
   `docs/coding-guidelines/`）：涵盖命名、注释、并发与数据竞争、错误处理、
   内存与资源管理、`unsafe` 使用、防御式编程等 —— 对应 **ALC_TAT/ADV 开发规范**。
2. **逐模块的安全与可靠性分析模板**（`docs/templates/security-template.md`）：
   要求每个模块给出**信任模型、unsafe 清单、内存安全不变量、线程安全、
   威胁分析表、FMEA、故障管理、隐私分析、审计清单**。已有模块示例：
   `core/kruntime/docs/security.md`、`net/knet/docs/security.md`、
   `drivers/virtio/docs/security.md`、`util/klazy/docs/security.md`。
   —— 对应 **ADV_ARC（安全架构）、AVA（脆弱性分析输入）**。
3. **配置管理**：Kconfig + Makefile + git + Jenkins CI（`Jenkinsfile`）。
   —— 对应 **ALC_CMC/ALC_CMS（配置管理）**。
4. **可复现构建与平台 defconfig**：`platforms/*/defconfig`，Linux 风格配置流程。
   —— 对应 **ALC_DEL/可复现性**。
5. **测试**：单元测试入口（`make UNITTEST=y run`），TEE 单测。
   —— 对应 **ATE（测试）**，但覆盖率需量化。

---

## 5. SESIP Level 5 含义与对本项目的关键判断（⚠️ 重点）

SESIP（Security Evaluation Standard for IoT Platforms，GlobalPlatform）是基于
Common Criteria 裁剪的 IoT 平台评估方法学，分 L1–L5。各级大致对应抗攻击能力：

- **L1** 自评估；**L2** 黑盒渗透（Basic）；**L3** 白盒渗透（Enhanced-Basic，IoT 最常用）；
- **L4** 中等攻击潜力（Moderate，AVA_VAN.4）；
- **L5** **高攻击潜力（High，AVA_VAN.5）**，证据要求最重，可对应较高 CC EAL 水平，
  需源码级脆弱性分析、（半）形式化的设计/安全策略论证、完整生命周期证据。

**对本项目意味着什么 —— 需在对接会上重点讨论的三件事：**

1. **TOE 范围必须收敛。** 对一个 ~19 万行、含 1955 处 `unsafe`、四架构的宏内核整体做
   AVA_VAN.5 评估，工作量与成本极高、周期极长，且与 SESIP「平台/组件」定位不符。
   **强烈建议把 TOE 限定为安全关键子集**，候选方案见下表，请实验室协助裁定：

   | 方案 | TOE 范围 | 评估难度 | 说明 |
   |------|----------|----------|------|
   | A（推荐） | **TEE 子系统**（`tee/`）+ 其依赖的密码、安全存储、HUK、DICE 度量/证明、TA 验签 | 高但可控 | 安全功能集中、边界清晰，最贴合 SESIP 平台定位 |
   | B | 仅密码与安全存储核心（crypto + secure storage + RNG + key mgmt） | 中 | 范围最小，声明也最聚焦 |
   | C | 整机内核 + TEE | 极高 | L5 下基本不现实，仅作对照 |
   | D | 复合评估（Composite）：底层硬件/固件已认证，X-Kernel 作为上层组件 | 视底层而定 | 若海光 CSV / 平台 RoT 已有认证可大幅减负 |

   TOE 之外的部分将作为 **TOE 运行环境（Operational Environment）** 并以假设/依赖声明。

2. **L5 是否为真实需求。** 业界 SESIP L5 认证极少，成本与周期远高于 L3/L4。
   请与实验室确认：目标市场/客户是否**确需 L5**，还是 L3（白盒）或 L4 即可满足。
   这直接决定证据深度与预算。

3. **`unsafe` 论证是 L5 的核心攻防点。** Rust 的内存安全是有力的「软件攻击抵抗」论据，
   但 1955 处 `unsafe` 中仅 ~7% 有 `SAFETY:` 注释。L5 评估师会逐一审视 TOE 内
   `unsafe` 的安全性论证。**需在 TOE 范围内将 `SAFETY:` 覆盖率补齐至 100%**。

---

## 6. 已识别差距与待办（自评，便于实验室预估工作量）

| 编号 | 差距 | 影响 | 建议动作 |
|------|------|------|----------|
| G-1 | TOE 范围未定 | 阻塞 ST 编写 | 对接会上与实验室共同裁定（见第 5 节） |
| G-2 | `SAFETY:` 注释覆盖率低（~7%） | AVA_VAN.5 直接受影响 | TOE 内逐块补齐论证 |
| G-3 | 尚无 Security Target（ST） | 评估前置必需 | 基于第 3 节映射起草 ST |
| G-4 | 部分子系统缺 `security.md` | ADV/AVA 证据不全 | 按模板补全 TOE 内模块 |
| G-5 | 测试覆盖率未量化 | ATE 证据 | 引入覆盖率统计并设阈值 |
| G-6 | HUK/OTP 当前为 `otp_stubs` | 信任根真实性 | 明确目标平台真实 HUK/RoT 绑定 |
| G-7 | 安全更新/缺陷修复流程（ALC_FLR）未文档化 | L5 必需 | 编写缺陷处置与更新流程 |
| G-8 | 形式化/半形式化设计证据缺失 | L5 可能要求 | 与实验室确认 L5 对（半）形式化的具体要求 |

---

## 7. 建议的对接会议程

1. 产品与架构介绍（本简报第 1–4 节，约 30 分钟）
2. 目标认证级别确认：L5 vs L3/L4 的成本/收益（第 5.2 节）
3. **TOE 范围裁定**（第 5.1 节，核心议题）
4. SFR/安全声明初步映射评审（第 3 节）
5. 现有证据盘点与差距确认（第 4、6 节）
6. 评估方法、时间表、报价与里程碑
7. 后续材料清单与责任分工

---

## 8. 需向实验室澄清的问题清单

- 贵方是否具备 **SESIP（含 L5）** 的授权/资质？过往 L5 案例？
- L5 在贵方方法下对**（半）形式化设计/安全策略建模**的具体证据要求？
- 是否支持**复合评估（Composite）**？对底层硬件/固件（如海光 CSV、平台 RoT）
  已有认证的复用规则？
- 对 **Rust `unsafe` 论证**与内存安全声明的评估方式与证据格式？
- 时间表与报价对 TOE 规模的敏感度（用于反推 TOE 收敛目标）？
- 是否需要遵循特定 **Protection Profile**？

---

## 9. 拟向实验室提交的初始材料清单

- [x] 本对接简报（本文件）
- [ ] 架构设计说明（汇总各 `docs/design.md`）
- [ ] 安全架构说明（汇总各 `docs/security.md` + 信任模型）
- [ ] Security Target 草稿（待 TOE 确定后）
- [ ] 编码规范与开发流程说明（`docs/coding-guidelines/`）
- [ ] 配置管理与构建说明（Kconfig/Makefile/Jenkins）
- [ ] 测试说明与覆盖率报告
- [ ] 密码算法与密钥管理说明（含国密 SM3/SM4）
- [ ] DICE 度量启动与证明设计说明

---

*本简报基于当前代码库自动盘点生成，数据截至最新提交。具体安全声明与 TOE 范围以
正式 Security Target 与实验室评估结论为准。*
