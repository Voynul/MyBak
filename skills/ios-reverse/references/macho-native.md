# Mach-O、dyld 与 native 分析

## 从实际 slice 开始

记录目标文件哈希、CPU/subtype、UUID、构建平台和工具的加载基址。fat 中每个 slice 独立分析；真机 arm64 与 arm64e、模拟器和 PlayCover 产物不能混用偏移或类型结论。

对相关代码检查 segment/section、依赖、导出/符号表、初始化函数、ObjC/Swift 元数据及加载命令。`LC_LOAD_DYLIB`、`LC_RPATH`、`@rpath`、`@loader_path` 和 `@executable_path` 需结合加载者与实际运行映像解析。链接声明不证明对应实现已经加载或执行。

代码加密时，清晰的 load command 和元数据不代表函数体可分析。运行时导出的代码还可能含已重定位地址、绑定状态和缺失页，需要明确转换过程。

## 地址换算

在同一 slice 的文件支持区域内，某 segment 的文件偏移为 `fileoff`、虚拟地址为 `vmaddr` 时：

```text
slice 内文件偏移 = fileoff + (静态虚拟地址 - vmaddr)
运行时地址 = 原始映像虚拟地址 + 该映像的 ASLR slide
fat 容器内文件偏移 = slice 起点 + slice 内文件偏移
```

公式仅在地址落入相应映射范围且已确认工具未另行重定位时适用。zero-fill 区没有对应文件字节。工具数据库地址、模块相对偏移和原始虚拟地址分别记录，不用同一个基址解释全部地址。

分析间接调用时考虑 stubs、GOT、绑定与 chained fixups；指针认证、相对指针或运行时解码字段不能直接当普通指针读。arm64e/PAC 下优先使用工具支持的解析和真实调用关系，不随意掩掉高位以构造可调用地址。

## 函数与算法恢复

从目标端点、消息、调用者、参数或数据结构追踪上下游；名称和加密常量只形成候选。结合 [Objective-C/Swift](objc-swift.md) 处理隐式参数、对象生命周期、结构体返回、泛型和异步入口。

从实际访问宽度、偏移与多个调用点恢复结构，不根据一处 `ldr` 自动确定完整类型。类型推断和重命名可逐步改善阅读，但必须保留原始符号/UUID/地址以便复查。

依赖少的函数可考虑指令模拟；依赖 dyld、ObjC runtime、Swift runtime、Keychain 或系统框架时，先估算运行环境补齐成本。Android JNI 模拟器不能直接提供 iOS 环境。模拟中人为补入的时间、随机数、对象与系统返回值需说明，不能把桩函数输出当应用事实。

## 跨文件符号与完成范围

匹配 dSYM、崩溃日志和二进制时核对 UUID 与架构；相同文件名不够。dyld shared cache 中的系统实现可能不以独立 dylib 出现在文件系统，查不到路径或导出不证明没有调用。

工具调用见 [native 工具](tools/native.md)。轨迹与 VM 问题见 [保护分析](protection-analysis.md)。只恢复某条输入路径时，交付该路径与未覆盖条件，不扩大为完整程序语义。
