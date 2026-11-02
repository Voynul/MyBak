# 包结构侦察

## 确认包与载荷身份

IPA 通常是包含 `Payload/*.app` 的 ZIP。先查看归档目录与各 bundle 的 `Info.plist`，结合 `CFBundleIdentifier`、版本、`CFBundleExecutable`、包类型、支持平台及来源判断目标。多个主应用、重复条目、异常路径或 plist/可执行文件不匹配应保留为异常，不任选一个继续。

主程序、`PlugIns/*.appex`、framework 和 dylib 可有独立的代码与签名身份。用户问扩展、通知、分享或后台行为时，分别检查相关 bundle，不以主程序的架构、加密或签名状态代表全部嵌套代码。

盘点可使用 [附带离线工具](tools/offline.md)。工具只读取指定文件，不自动解包、执行二进制或扫描设备私有数据。

## 声明用于定位，不代替运行事实

URL types/query schemes、ATS、后台模式、BGTask 标识、scene 和扩展配置用于定位入口与条件；`UsageDescription` 说明权限请求用途，不证明用户曾授权或相关 API 实际调用。隐私 manifest、运行时授权与用途文案是不同材料。

代码签名内 entitlements、provisioning profile 允许的 entitlements、运行环境实际授予的能力分别核对。静态提取 XML 成功不验证 CodeDirectory/CMS、证书链、profile 匹配或设备接受；只看到 DER blob 而解析器未支持时，不能写成无权限。主程序、扩展和嵌套代码各有自己的声明范围。

Frameworks 清单与 SDK 名称只形成候选：静态链接可能没有独立 framework，包内文件也可能没有加载，版本字符串可能残留或带补丁。需要安全影响判断时按需读取 [安全问题证据](security-review.md)，不因此默认启动全量审计。

## Mach-O 与加密范围

- 区分 thin、fat/universal、架构及构建平台。arm64 也可能是模拟器或 macOS 产物，CPU 类型不能单独确定平台。
- `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` 的 `cryptoff`、`cryptsize` 和 `cryptid` 描述该 slice 的加密声明。非零 `cryptid` 说明声明加密，代码分析可能受限；未声明或值为零不能单独证明导出正确。
- 文件头、字符串、资源和部分未加密区域仍可能有分析价值。不要因代码区域受保护而宣布整个 IPA 无法分析。
- 需要明文代码时优先使用用户已有的开发构建或可验证导出；必要时才在允许的目标环境中获取运行时映像。内存映像不天然包含可重签、可安装的完整包。
- 原包、解密导出、重签包、PlayCover 安装包和运行时 dump 分别记录哈希、UUID、架构和转换过程。不要把不同阶段的文件当作同一证据。

## 找到实际业务载荷

包内类名、端点、资源和 framework 用于形成候选；再核对加载与调用关系。检查 RN bundle、Hermes 头、Flutter framework、Unity 数据或 WebView 资源时，不按文件后缀直接判定业务实现。

优先使用已有可读 JS、源码映射或符号信息，避免直接进入更昂贵的字节码或 AOT 恢复。热更新、远程配置和按需下载可能改变当前运行代码，包内缺失不证明功能在服务端。

如需提取归档，先处理重复名称、路径穿越、绝对路径、符号链接和输出冲突，写入新的受控目录。归档名称相同或解压成功均不能代替样本身份确认。
