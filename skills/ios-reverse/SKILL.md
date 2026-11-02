---
name: ios-reverse
description: 对 iOS/iPadOS 的 IPA、应用包、Mach-O、Objective-C/Swift 和运行中应用开展逆向分析，覆盖动态 Hook、协议与算法还原、跨平台运行时，以及用户明确要求的应用修改、重签名和验收。不用于普通 iOS 源码开发、Xcode 构建修复或单纯装机；混合任务仅对逆向取证部分使用。
---

# iOS Reverse

从用户提供的应用产物、运行现象和协议样本还原 iOS 应用的实现与行为。默认进行分析并直接回答；只有用户要求修改、注入或重签名时，才进入相应修改分支。

## 范围与执行自由度

- 面向已确认来自 iOS/iPadOS 的 IPA、`.app`、可执行文件、framework、dylib、扩展和相关运行数据。单个 Mach-O 或 `.app` 也可能来自 macOS，应通过来源、包元数据和构建平台确认，不能仅按扩展名判断。
- 已有反编译文本、协议样本或崩溃记录可以直接分析，不要求重新解包、反编译或连接设备。普通 Swift/Objective-C 源码开发不足以触发本技能。
- 本技能独立可用；全部操作说明、经验和附带脚本位于本目录，不需要加载其他技能文件，也不依赖某个 Agent 品牌、固定宿主路径或上游仓库。
- 文档提供判断依据与可选路线。Agent 可按证据自主选择工具、顺序、组合与中间产物；工具表和专题表均不是能力上限，不要求逐项执行。
- 本地分析已有文件不等于获得设备、账户、私有数据或在线服务的访问权限。动态采集、线上请求及实际修改遵循用户已授权的对象与操作范围，不为普通静态任务追加无关审批。

## 最小启动

1. 明确问题、目标与交付物；读取任务目录中适用的项目规则。存在与当前目标匹配的历史状态时可恢复，不为简单问题自动创建状态文件或正式报告。
2. 确认输入绝对路径和来源，区分原始 IPA、解密导出、已重签包、安装后包、模拟器构建与 PlayCover 改造产物。
3. 先判断逻辑归属：Objective-C、Swift、native、JS/Hermes、Dart、IL2CPP 或服务端。设备不可用时可以继续离线分析。
4. 需要运行验证时，再确认目标环境、进程身份和可用权限。真机、模拟器、Mac 上运行的 iOS 应用与 PlayCover 不互相替代。
5. 仅验证当前步骤需要的工具能力，复用本任务内结果。环境或连接变化后再检查，避免每次加载全套工具。

## 经验路由：按问题选择知识

只读取当前问题相关的文档，可组合多个专题；本表路由的是本技能内部经验。

| 问题或线索 | 按需读取 |
|---|---|
| IPA 身份、扩展、架构、加密与载荷归属 | [包结构侦察](references/package-recon.md) |
| 启动、页面、Scene、SwiftUI、后台或扩展的功能入口 | [应用入口定位](references/app-entrypoints.md) |
| 真机、模拟器、非越狱调试、PlayCover 或远程宿主 | [环境判断](references/environment.md) |
| Mach-O、dyld、地址换算、native 算法与模拟执行 | [Mach-O/native](references/macho-native.md) |
| Objective-C 消息、Swift 元数据、闭包与异步调用 | [Objective-C/Swift](references/objc-swift.md) |
| 动态 Hook、原函数调用、加载时机与轨迹 | [运行验证](references/runtime-hook.md) |
| TLS、HTTP/2/3、协议字段、请求签名与加解密 | [网络与算法](references/network-algorithms.md) |
| 沙盒、Keychain、缓存、App Groups、WebView 与系统交互 | [存储与系统交互](references/data-system.md) |
| 系统框架实现、dyld shared cache、Mach IPC/MIG/XPC | [系统实现与 IPC](references/system-internals.md) |
| 用户要求安全审计，或具体问题需要判定安全影响与误报 | [安全问题证据判断](references/security-review.md) |
| 版本变化、函数匹配、修复确认与行为差异 | [版本差分](references/version-diffing.md) |
| RN、JS bundle、Hermes、JS bridge | [React Native/Hermes](references/react-native-hermes.md) |
| Flutter、Dart snapshot/AOT、平台通道 | [Flutter/Dart](references/flutter-dart.md) |
| Unity、Mono、IL2CPP 与 metadata | [Unity/IL2CPP](references/unity-il2cpp.md) |
| 混淆、VMP/JSVMP、反调试、完整性响应 | [保护与反分析](references/protection-analysis.md) |
| 二进制或资源修改、注入、重签、装机和运行验收 | [修改与签名验收](references/patch-sign-verify.md) |
| 证据定位、重命名、可选状态与结论范围 | [证据与工作状态](references/evidence-state.md) |

## 工具路由：选定实现后读取操作说明

经验与工具是多对多关系。先确定所需能力，再匹配宿主实际暴露的接口；不凭工具名称推测功能或参数。

| 选定的实现 | 操作说明 |
|---|---|
| IPA/Mach-O 离线盘点、plist 与归档分析 | [离线工具](references/tools/offline.md) |
| idalib-mcp、等价无头反汇编或元数据分析器 | [native 工具](references/tools/native.md) |
| Frida MCP、CLI、Gadget、LLDB 或原函数 RPC | [插桩与调试工具](references/tools/instrumentation.md) |
| mobile-mcp、iOS 设备 CLI、模拟器或远程设备接口 | [设备工具](references/tools/device.md) |
| Reqable、其他代理、抓包文件或进程内观测 | [网络工具](references/tools/network.md) |
| codesign、签名器、provisioning profile 与安装器 | [包与签名工具](references/tools/signing.md) |

能力发现、缓存和缺失处理见 [工具能力规则](references/tool-capabilities.md)。默认优先使用无头接口；用户指定 GUI 或确有操作需要时可以选择 GUI，但不静默接管已有分析会话。缺少某个工具只影响依赖它的分支，工具失败或未命中不证明目标逻辑不存在。

## 证据与完成标准

- 结论对应真实文件、UUID/架构、代码位置、日志、协议字节或可复查操作。区分事实、推断、待验证假设与已否定假设。
- 加密标记、反编译结果、符号名称和单次 Hook 命中均有范围限制。`cryptid=0` 不能证明文件完全恢复、来源可信或可运行。
- 算法验证使用配对的真实输入输出，区分独立实现、调用原函数和模拟执行。离线匹配不等于在线服务接受。
- 原始 IPA、Mach-O、签名材料和证据保留不动；修改产物写入新路径。不自动清理、重签、安装、终止其他会话进程或改变设备安全设置。
- 签名成功、安装成功、启动成功和目标行为验证是不同结果，分别说明已验证范围。
- 按用户需要交付结论、脚本或文档；不强制报告、固定样本数、台账、工具全检或统一流水线。

