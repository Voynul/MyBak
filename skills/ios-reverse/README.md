# ios-reverse

用于帮助 Agent 分析 iOS/iPadOS 应用的独立技能，面向 IPA、应用包、Mach-O、Objective-C/Swift 与运行中的应用。提供按问题加载的逆向经验、工具使用说明，以及只读离线盘点脚本。

本文件面向使用者，说明功能与目录用途；Agent 的入口是 [SKILL.md](SKILL.md)，不需要预先阅读本 README 或加载全部文档。

## 功能范围

- 包结构与身份确认：区分主应用、扩展、framework、架构、构建平台和加密声明，定位实际业务载荷。
- 静态与运行分析：Mach-O、Objective-C 消息、Swift 元数据与 ABI、UIKit/Scene/SwiftUI 入口、动态 Hook、原函数调用和轨迹。
- 协议与系统交互：网络流量、请求签名、加解密、本地存储、Keychain、WebView、App Groups、IPC 与系统框架。
- 跨平台与保护专题：React Native/Hermes、Flutter/Dart、Unity/IL2CPP、VMP/JSVMP、反调试和完整性响应。
- 按需深入：版本差分、安全问题证据与误报判断、dyld shared cache、Mach IPC/MIG/XPC。
- 经用户明确要求的修改：资源或二进制修改、注入、重签名、安装和行为验收，分别说明验证结果。

这些内容提供分析方法与判断经验，不代表附带了各平台的完整分析器或已自动完成真实设备验证。普通源码开发、Xcode 构建修复和单纯装机不属于本技能的主要用途。

## 使用方式与设计

将完整目录放入支持 Agent Skills 的宿主能够发现的位置，保留 `SKILL.md` 与各子目录的相对关系。无需依赖某个 Agent 品牌、固定本机路径或其他技能目录。

经验路由回答需要哪些知识，工具路由回答选定实现后怎样操作。两者可以组合，文档不是固定流水线或能力上限。Agent 可以根据当前问题自主选择工具、顺序、证据与输出。

工具只在相关分支首次需要时确认，并在同一任务内复用结果；不要求每次启动检查所有依赖，也不自动安装工具。默认优先使用无头接口，缺少某个工具只影响依赖它的步骤。静态文件分析可以在 Windows、Linux 或 macOS 上进行；真机调试、Apple 签名与安装等能力需按实际环境确认。

## 目录与文件用途

| 位置 | 用途 |
|---|---|
| [SKILL.md](SKILL.md) | Agent 入口：适用范围、核心判断、经验路由、工具路由和完成标准 |
| `references/` | 按问题加载的经验文档，不要求全部阅读 |
| `references/tools/` | 选定工具实现后读取的操作说明 |
| `scripts/` | 实际任务可使用的辅助脚本 |
| `maintenance/` | 维护技能与脚本时使用的检查和回归测试，不是每次分析的前置步骤 |
| `README.md` | 面向使用者的功能、目录和验证说明，不是 Agent 的运行前置文档 |

### 分析经验

| 文件 | 作用 |
|---|---|
| [package-recon.md](references/package-recon.md) | 包身份、载荷归属、加密与签名声明的解释边界 |
| [app-entrypoints.md](references/app-entrypoints.md) | UIKit、Scene、SwiftUI、页面、后台任务和扩展入口定位 |
| [environment.md](references/environment.md) | 真机、模拟器、越狱/非越狱、PlayCover 与宿主权限差异 |
| [macho-native.md](references/macho-native.md) | Mach-O、地址换算、依赖、native 函数与算法恢复 |
| [objc-swift.md](references/objc-swift.md) | Objective-C 消息、Swift 元数据与 ABI、对象/值生命周期和 SwiftUI 状态观察 |
| [runtime-hook.md](references/runtime-hook.md) | Hook 边界、加载时机、参数与返回值、原函数调用和观测影响 |
| [network-algorithms.md](references/network-algorithms.md) | 协议字节、网络覆盖、签名与加解密还原、配对样本验证 |
| [data-system.md](references/data-system.md) | 沙盒、数据库、Keychain、缓存、App Groups 与 WebView |
| [system-internals.md](references/system-internals.md) | dyld shared cache 匹配与提取边界、Mach IPC/MIG/XPC |
| [security-review.md](references/security-review.md) | 按需安全审计，区分候选与证明、严重程度与置信度，识别误报 |
| [version-diffing.md](references/version-diffing.md) | 包、声明、载荷、函数与运行行为的版本差分 |
| [react-native-hermes.md](references/react-native-hermes.md) | RN 业务载荷、Hermes 版本、JSI/bridge 与热更新判断 |
| [flutter-dart.md](references/flutter-dart.md) | iOS Flutter 载荷、Dart AOT/snapshot 与平台通道 |
| [unity-il2cpp.md](references/unity-il2cpp.md) | Unity/IL2CPP 代码与 metadata 配对、native 与托管语义关联 |
| [protection-analysis.md](references/protection-analysis.md) | 混淆、VM、反分析、检测与完整性响应的证据判断 |
| [patch-sign-verify.md](references/patch-sign-verify.md) | 修改副本、嵌套代码签名、安装与目标行为验收 |
| [evidence-state.md](references/evidence-state.md) | 证据定位、命名、敏感材料、可选状态和交付范围 |
| [tool-capabilities.md](references/tool-capabilities.md) | 工具发现、任务内复用、缺失处理与独立使用 |

### 工具操作说明

| 文件 | 作用 |
|---|---|
| [offline.md](references/tools/offline.md) | 附带盘点脚本的参数、输出、范围、状态与退出码 |
| [native.md](references/tools/native.md) | idalib-mcp、等价无头分析器、元数据与符号工具 |
| [instrumentation.md](references/tools/instrumentation.md) | Frida、LLDB、Gadget、rootless、最小探针与排错 |
| [device.md](references/tools/device.md) | 设备发现、应用/进程确认、UI 触发、日志及连接问题 |
| [network.md](references/tools/network.md) | Reqable、其他代理、抓包文件与进程内采集 |
| [signing.md](references/tools/signing.md) | 签名器、entitlements、profile、嵌套签名与安装工具边界 |

### 脚本与维护检查

| 文件 | 作用 |
|---|---|
| [inspect_ipa.py](scripts/inspect_ipa.py) | 只读盘点 IPA/ZIP、`.app` 或单个 Mach-O，以 JSON 输出结果；仅依赖 Python 3.10+ 标准库 |
| [validate_skill.py](maintenance/validate_skill.py) | 检查入口、文档链接、运行文档可达性、独立性、代码块与 Python 语法；README 无需从入口可达，但仍检查链接 |
| [test_inspect_ipa.py](maintenance/test_inspect_ipa.py) | 使用临时生成的合成样本测试解析、异常输入与输入保护 |

## 离线盘点脚本

在技能目录查看参数：

```powershell
python -X utf8 -B scripts/inspect_ipa.py --help
```

将实际 IPA/ZIP、`.app` 或 Mach-O 路径作为位置参数。脚本不解包、不执行目标、不连接设备、不访问网络，也不写回技能或样本；结果输出到标准输出。单个读取文件默认上限为 256 MiB，可通过 `--max-member-mib` 调整。

输出包括样本大小与动态计算的内容哈希、bundle 身份、URL/ATS/后台/隐私用途等配置、直接嵌入的 framework/dylib 清单、thin/fat 架构、UUID、构建平台、加密命令及代码签名中的 XML entitlements。内容哈希用于区分实际输入，不作为技能文档的固定版本记录。

框架清单只盘点名称与路径，不解析其中所有代码；隐私用途说明不等同完整隐私 manifest 或运行授权。DER entitlements 会明确标记未支持，XML 解析也不验证签名真实性。脚本不判断目标是否可信、已完整解密、可安装或可运行，详细边界见 [离线工具说明](references/tools/offline.md)。

## 维护验证

在技能目录运行：

```powershell
python -X utf8 -B maintenance/validate_skill.py
python -X utf8 -B maintenance/test_inspect_ipa.py -q
```

结构检查用于发现链接、语法和独立性问题；回归测试使用合成格式样本。两者均不代表真实 IPA、设备连接、Hook、重签或 Agent 分析效果已经通过端到端验收。
