# 本地数据与系统交互

## 数据位置与获取方式

先区分应用 bundle、数据容器、App Group、扩展容器、模拟器与 PlayCover 的适配目录。路径可随安装变化，应由当前环境或用户提供的导出定位，不扫描整个用户目录来猜目标。

对 Preferences/plist、NSUserDefaults、SQLite/Core Data、缓存、WebKit 数据和业务文件，只读取与问题相关的数据。分析已有导出不自动授权连接设备并导出更多内容。

SQLite 的主库、WAL 和共享内存可能共同影响当前状态；优先使用一致快照或只读副本，注明采集时机。Core Data 的存储结构需要结合模型和迁移版本解释，不凭列名推测业务含义。

## Keychain 与缓存的证据边界

- Keychain 受 access group、签名身份、可访问性、锁定状态及其他访问控制约束。具有数据容器不代表能读取对应 Keychain。
- PlayCover 的 PlayKeychain 或 macOS Keychain 是具体适配环境的表现，不能推广到真机。不要默认调用凭据导出命令读取所有项目。
- NSURLCache/Cache.db 可能只保存部分缓存响应及元数据。内容取决于应用策略、版本与 schema；空缓存不代表无网络，缓存记录不能完整代表请求体、实时流量或当前会话。
- 重装、覆盖安装、重签或改变 access group 可能影响数据可见性，不能把无法访问直接解释为数据已被删除。

## 系统交互与状态来源

分析 URL scheme、Universal Links、通知、后台任务、App Groups、扩展、WKWebView message handler 或应用与系统服务交互时，分别检查声明、注册、触发条件、参数与实际结果。声明某项能力不证明已经获准、运行或产生效果。

WKWebView 的页面上下文、注入脚本、JS bridge 与 native 权限分开追踪；远程页面或配置可改变行为，包内资源不是唯一证据。

账户限制、广告、远程开关、内购/StoreKit、收据或证明相关判断需要追踪本地显示、客户端请求与服务端决定。改变本地布尔值或响应不能证明服务端权益发生变化。签名环境、receipt、App Attest 等变化只作为基于证据的候选原因，不自动扩大为修改目标。
