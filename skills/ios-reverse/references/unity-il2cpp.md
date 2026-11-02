# Unity、Mono 与 IL2CPP

## 确认运行时与配对产物

从实际 Unity 加载、managed assembly、IL2CPP metadata 和代码文件判断运行时。文件名、`UnityFramework` 或字符串不能单独证明业务代码采用某种后端。

iOS IL2CPP 代码可能位于主可执行文件或 UnityFramework，而不是 Android 的 `libil2cpp.so`。`global-metadata.dat` 及其位置也可能被变更或保护。记录应用版本、架构、UUID、metadata 哈希和来源，避免把不同构建的 metadata 与代码配对。

## 映射方法到实现

版本、注册结构、代码/metadata registration、泛型共享和优化影响映射。选择适配当前产物的解析工具，检查输出与真实代码的一致性；解析出方法名不等于全部地址正确。

泛型、thunk、裁剪、内联和实例/静态差异可能改变调用形态。调用前确认真实 ABI、运行时初始化、线程与对象生命周期，不能直接把所有方法按普通 C 签名调用。

metadata 被压缩、加密或按需恢复时，可从读取者、解码者和运行时使用点定位，按目标获取必要范围。内存 dump 的质量与完整性需验证，不要求先取得全量 dump 才能分析局部问题。

## 数据与运行验证

Mono 产物按实际程序集和 AOT/JIT 状态选择方法；不可因为发现程序集就假定可以动态替换执行。

资源、AssetBundle、Addressables 和热更新载荷与业务代码分别确认版本及加载关系。客户端资源与本地计算变化不等于服务端权益变化。只在用户要求修改时进入 [修改验收](patch-sign-verify.md)，保留原包和目标行为对照。
