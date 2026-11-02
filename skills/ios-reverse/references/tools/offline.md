# 独立离线工具

## 包与 Mach-O 盘点

本技能自带 [inspect_ipa.py](../../scripts/inspect_ipa.py)，仅依赖 Python 3.10+ 标准库。它接受一个 IPA/ZIP、`.app` 目录或单个 Mach-O，输出 JSON 到标准输出，不写目标文件、不解包、不启动应用、不访问网络。

在本技能目录查看真实参数：

```powershell
python -B scripts/inspect_ipa.py --help
```

将实际样本路径作为位置参数。`--max-member-mib` 限制单个读取文件的大小，默认 256 MiB；过大文件需由用户任务与内存条件决定是否调整，不把限制失败写成目标格式无效。

输出包含可取得的输入大小/哈希、各 bundle 的关键 plist 字段、可执行文件哈希、thin/fat slice、CPU/subtype、UUID、构建平台、加密命令和代码签名命令。主应用与直接扩展分别列出，不任选一个代表整个包。

- `configuration` 保留存在的 URL types/query schemes、ATS、后台模式、BGTask 标识、scene/扩展、storyboard 与隐私用途说明字段。`configuration_type_errors` 标记顶层类型异常，不声称验证了完整 plist schema，也不把缺失字段补成否或空授权；不收集本地化文案和 `PrivacyInfo.xcprivacy`。
- `embedded_code` 只列各 bundle 直接 `Frameworks` 下的 framework/dylib 名称、路径与符号链接标记，支持 ZIP 隐式目录；不解析这些二进制、识别全部 SDK、递归盘点任意目录或判断加载状态。需要进一步检查时明确选择对应文件。
- 各 slice 的 `code_signatures` 内记录签名范围与 `entitlements`。XML 槽解析保留完整字典与列表/布尔/整数类型；JSON 无对应的 plist Data/Date/UID 用显式 `plist_type` 标记。内容可能含身份标识，分享时按任务脱敏。

签名命令缺失为空列表，零长度区域为 `empty-signature-region`，有效 SuperBlob 内无 entitlement 槽为 `absent`；XML 成功为 `xml-parsed`，DER 存在但未解析为 `der-present-unsupported`。XML 与 DER 共存时仍单独保留 `der.status=present-unsupported`，不保证两者一致。另有 `unsupported-signature-format` 与带局部错误的 `malformed`，不能将它们当成缺失权限。

脚本只核对局部结构与范围，不恢复代码、不校验代码签名或 profile、不解析 DER entitlement 或全部 Mach-O 语义，也不判断样本是否可信、可安装或已完整解密。未知平台保留数值；加密命令缺失与 `cryptid=0` 分别记录。签名索引最多支持 4096 项，超过时返回 `index-limit-exceeded` 局部错误，不直接认定结构损坏。

为保护输入，脚本拒绝重复 ZIP 名称、异常成员路径和被选作 plist/可执行文件的符号链接；`.app` 中选取文件不得经符号链接逃逸根目录。异常会明确返回错误或 bundle 局部错误，不自动修复或丢弃证据。

CLI 返回 0 表示在支持范围内未发现解析错误，1 表示有 bundle/配置类型/签名声明局部错误，2 表示整体输入失败。DER 或未知签名格式的显式未支持状态不会单独导致非零退出；读取 JSON 中的状态后再下结论，退出 0 不代表完成全部验真。

## 开发验证

本目录还包含独立的 [结构检查](../../maintenance/validate_skill.py) 和 [解析器回归测试](../../maintenance/test_inspect_ipa.py)，均使用标准库：

```powershell
python -B maintenance/validate_skill.py
python -B maintenance/test_inspect_ipa.py
```

测试使用临时生成的合成格式样本，验证解析与输入保护；它们不是商店 IPA、真机、签名、Hook 或 Agent 分析效果的端到端测试。结构检查核对本技能引用、语法和独立性，不访问其他技能目录。
