# RustGateway macOS 单服务透明代理

当前交付 Rust 源码、宿主控制程序、Network Extension 入口和构建脚本。在 Windows 上对 Apple Silicon 与 Intel 两个目标做了编译检查，分别生成了 Provider 静态库及两个 Mach-O 目标文件。尚无完整的 macOS 链接、签名、启动、设备授权、透明代理或模型回复证据。不能安装这些中间文件来开启保护。

## 接入路径

1. 宿主从自己的应用包标识派生扩展标识，调用系统扩展的申请和撤销接口。网络配置没有精确匹配、存在多份、遇到其他提供方或未获得交互确认时，不修改已有配置。
2. 系统扩展只申请一个目标 IP 的 443 端口。每条流先核对来源签名标识、登记的二进制标识、目标与协议。此处的拒绝分支接手并关闭该流。按 [Apple 透明代理文档](https://developer.apple.com/documentation/networkextension/netransparentproxyprovider)，直接返回 `false` 会使流量继续直连。命中此地址的其他软件也可能无法使用。未命中规则的地址、其他端口和已建立的连接均未接管。
3. TCP 流通过原生异步读写适配器交给 Windows 共用的 Rust TLS 审查组件。先验证服务名，再检查完整的 HTTP/1.1 操作或逐条 WSS 消息，通过后才允许写入独立校验的固定上游。所匹配的 UDP 流关闭。不存在解密失败后直通的逻辑。扩展停用或退出时系统能否维持阻断仍需实测。
4. macOS 目前只输出决策与位置类型，桌面通知未接入。仅可在受控的单一测试用户环境联调，跨用户身份、设备全局兜底和真实应用兼容性都未通过验收。

## 在获准的 Mac 上构建

在仓库根目录使用有 Xcode SDK 和 Rust 2024 工具链的 macOS 13.3 或更新系统。下面的团队编号和包标识仅作格式示例，实际构建必须匹配获准的开发者配置。

```sh
cargo test --locked --manifest-path macos/Cargo.toml
bash macos/build.sh --metadata ABCDE12345 com.example.RustGateway
bash macos/build.sh ABCDE12345 com.example.RustGateway
```

第一条脚本命令只生成配置模板。第二条按本机架构构建未签名的宿主和内嵌系统扩展，在独立的 `target/RustGatewayNE.*` 目录输出。脚本不申请权限、不签名、不加载、不改网络或信任。构建会使用仓库上层的 Rust 核心，须保留完整项目。

有权限的发布方需核对宿主及扩展标识、描述文件、Developer ID、系统扩展安装权限、App Group 与 Network Extension 能力，并按正常发布流程签名和公证。模板假设团队 ID 同时用作应用标识前缀。Mach 服务名须以获准的组名开头。参阅 [Network Extension 权限](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)、[系统扩展入口](https://developer.apple.com/documentation/networkextension/neprovider/startsystemextensionmode%28%29) 和 [Apple 对组名前缀的说明](https://developer.apple.com/forums/thread/776759)。

## 配置、使用与撤销

由设备管理者在 Provider 的 `NSHomeDirectory()/Library/Application Support/RustGateway` 安全预置文件。目录和直属配置仅限所有者访问，普通配置文件须属同一所有者且没有额外硬链接。服务、证书和策略格式见项目 `windows/https/INTEGRATION.md`。额外的 `application.txt` 为两行，第一行是已批准测试程序的签名标识，第二行是系统流元数据中与已批准版本对应的 `sourceAppUniqueIdentifier` 的十六进制表示。无法确认标识时不可用通配符替代。不得把真实凭据或叶证书私钥放进源码、日志或应用包。

仅在签名与权限齐备、测试应用已退出并允许修改系统网络状态时，从终端运行已安装宿主的 `Contents/MacOS/RustGateway`。无参数只打印帮助。按顺序单独执行 `activate` 和 `enable`，每步均要求输入对应操作和本包标识。系统返回成功只表示该请求被接受。再启动独立测试账号，按正常、风险、重试、工具回填、修改后重交的顺序逐条核验上游应用字节。退出测试应用后按需执行 `stop`、`remove`、`deactivate`，核对平台实际状态。不得绕过设备审批或证书验证。
