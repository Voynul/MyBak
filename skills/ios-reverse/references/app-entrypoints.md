# 应用入口与生命周期定位

用于寻找目标行为从哪里进入应用；不要求对整个生命周期做全量跟踪。声明、候选方法和运行命中分开看，先沿用户关心的操作建立最短路径。

## 选择实际入口

| 目标行为 | 静态线索与观察边界 | 解释限制 |
|---|---|---|
| 进程启动、早期注册 | Mach-O entry point、初始化函数、ObjC `+load`、`main`、`UIApplicationMain` | 构造器可能早于主函数；启动器也可能把业务交给 framework |
| UIKit 启动 | AppDelegate、`application:didFinishLaunchingWithOptions:`、主 storyboard | AppDelegate 不一定负责场景窗口和当前页面 |
| 多窗口与恢复 | `UIApplicationSceneManifest`、SceneDelegate、`scene:willConnectToSession:options:`、scene 激活与断开回调 | 同一进程可有多个 scene；不以单个全局 window 解释全部 UI |
| 页面与用户操作 | ViewController 生命周期、target-action、delegate、手势和导航 | 页面出现不证明用户操作已进入目标分支；复用与重复展示会影响次数 |
| SwiftUI | `App` 协议入口、`Scene`/`WindowGroup`、`body`、action、状态与模型更新 | 符号可能剥离或内联，可能通过 delegate adaptor 接入 UIKit；不把 `body` 求值等同一次业务操作 |
| URL、Universal Link、通知 | URL 声明、associated domains、App/Scene 回调、通知处理与 completion | 冷启动、热启动和场景连接的参数路径可能不同；声明不证明可触发 |
| 后台任务 | `UIBackgroundModes`、`BGTaskSchedulerPermittedIdentifiers`、注册点、任务处理和结束/过期回调 | 系统决定调度；任务未运行可能是条件未满足，不直接推断被检测 |
| 扩展 | `NSExtension`、扩展点、principal class/storyboard、扩展上下文 | 扩展常有独立进程和期限；附加主进程不保证看到分享、通知服务等扩展的执行 |

SwiftUI 的 `@main` 是源码层标记，发行二进制不保证保留可直接搜索的文本。用实际符号、元数据、调用关系和运行事件定位；不凭某个类名缺失判定没有 SwiftUI。

## 把触发与结果连起来

结合用户操作、进程/scene/对象身份、参数与最终消费位置关联事件。网络和异步任务可能在页面退出后继续，线程号或回调名字不足以建立因果关系。

spawn 可用于早期观察，但可能改变恢复、通知、启动选项和调试状态。需要解释正常用户行为时，与当前环境下的实际启动方式比较。不要为了观察自动杀进程或清空状态。

入口在主程序、业务 framework 或跨平台运行时之间迁移时，继续追踪实际业务载荷。纯 Swift/SwiftUI 的对象与状态观察见 [Objective-C/Swift](objc-swift.md)，具体插桩方法见 [运行验证](runtime-hook.md)。
