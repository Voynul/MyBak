# Frida、Gadget 与调试工具

方法见 [运行验证](../runtime-hook.md)，环境判断见 [目标环境](../environment.md)。

## 连接与会话

先区分本地 Mac 进程、USB/远程真机、模拟器与 Gadget。根据真实工具描述选择设备/目标，轻量确认应用或 PID 身份；bundle ID、进程名与 PID 不互换。记录本任务创建的 session、脚本和辅助进程，以便正确释放。

Frida host、server/Gadget、工具前端及目标架构需要兼容。非越狱场景通常依赖可调试目标及适当的开发/签名条件，不能由连接成功推导任意应用可注入。开发服务/DDI 或支持条件按当前版本错误定位，不预先安装全部组件。

越狱设备还需区分 rootful/rootless、bootstrap 与实际安装包。rootless 的工具和依赖可能位于重定位前缀，例如 `/var/jb`，但不能仅凭目录名断定安装位置或兼容性。查询已有安装记录、真实可执行文件与错误，不把 rootful 路径直接套用，也不为 attach 失败自动重装、提权或重启服务。

## 最小探针与分层排错

先用不修改业务状态的最小脚本区分连接/加载问题与目标 Hook 问题。例如在已经授权连接的目标中执行：

```javascript
console.log(JSON.stringify({
  pid: Process.id,
  arch: Process.arch,
  pointerSize: Process.pointerSize,
  objcBridge: typeof ObjC !== 'undefined',
  objcAvailable: typeof ObjC !== 'undefined' ? ObjC.available : null
}));
```

它只确认当前进程内脚本执行与 bridge 状态，不证明目标类、Hook 或业务行为可用。排错时按真实错误缩小到设备发现/权限、session、脚本编译与加载、模块与目标、ABI/数据读取、业务触发。保留第一处具体错误，不用通用绕过脚本掩盖基础故障。CLI 参数先查当前 `--help`，不照搬旧版 `--no-pause` 等选项。

## Gadget 的环境与配置

Gadget 需要由目标进程实际加载，复制 dylib 到包内不代表已生效。改变 load command、嵌入依赖与重签进入 [修改分支](../patch-sign-verify.md)，不要把普通附加分析自动升级为注入安装。

- 配置名按当前官方规则与实际库名核对。例如 `FridaGadget.dylib` 对应 `FridaGadget.config`，不能直接追加为 `.dylib.config`。库在 `Frameworks` 时的父目录查找有特定条件，不假设任意路径都能发现配置。
- `listen` 适合已有控制端主动连接；`connect` 用于连接兼容的控制服务；`script`/`script-directory` 用于预置脚本加载。按任务选择，不要求全部配置，且不默认开放外部监听或自动下载远程脚本。
- 启动停住时核对 interaction、`on_load` 等当前版本配置、控制端连接与端口冲突；不要直接认定应用崩溃或被检测。
- `code_signing: required` 的受限模式会禁用 Interceptor API。官方说明的 jailed iOS 条件涉及 Gadget 加载前的调试器状态；运行后再 attach 不能被假定为等价。Gadget 已加载不代表可以任意 Hook，不自动调整设备安全策略来满足条件。

配置 schema 和版本限制见 [Frida Gadget 官方文档](https://frida.re/docs/gadget/)。只在当前分支需要时核对，不每次联网检查全部工具。

## 脚本兼容与生命周期

- 以当前 JS API 和实际加载器为准。Frida 17 起 ObjC bridge 不再内置于 GumJS；自建 agent 可能需要显式引入并打包 `frida-objc-bridge`，REPL/frida-trace 的加载方式可能已提供桥接。先确认具体入口，不把 bridge 缺失写成目标没有 ObjC。
- 查询模块/导出、读取内存和异步接口按当前版本确认。旧脚本报 API 错误时先修正兼容性，不不断叠加检测绕过。
- ObjC bridge 可用后仍需确认运行时已就绪、目标类已加载和方法确实存在。纯 Swift 函数不保证通过 ObjC 可见。
- 保留原函数语义，避免 Hook 递归、重复附加和丢失异常。状态修改或主动调用按实际副作用处理。
- 结束时卸载本任务脚本并 detach 自有会话；不终止用户已有进程或共享服务。spawn 的目标是否结束由当前任务要求决定。

## LLDB 与其他调试接口

使用当前设备/宿主支持的连接方式与调试服务，确认符号、UUID、slide 和暂停状态。断点、表达式求值与函数调用可能改变时序或业务状态，不将其全部描述为被动观察。

没有 Frida 时可用已有日志、可调试构建、LLDB、离线映像或用户提供样本补证，不要求先换工具链。需要核对接口时查阅 [Frida JavaScript API](https://frida.re/docs/javascript-api/) 和 [Frida iOS](https://frida.re/docs/ios/)，不默认每次联网检查。
