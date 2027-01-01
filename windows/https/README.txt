RustGateway · Windows x64 本机复验
================================

这个包只连接回环地址，不能保护 WorkBuddy 的日常对话。
没有安装器、驱动、私钥、根证书或改写系统 hosts 的命令。

1. 双击 01-Verify-HTTPS.cmd
   进程内测试域名映射和临时证书只在本次测试有效。每一行是一条逻辑请求。
   查看 application_bytes 和 requests。风险消息、历史、工具回填和重试均应为 0。
   wss_before_allow 是长连接上的首条风险请求，收到后上游仍未建立连接。
   wss_edited 与 wss_first 复用已建立的上游连接，修改后可再次收到回执。
   应有 22 条结果，4 次放行，18 次拒绝或中止。
   最后一行应有 passed=true，protected=false。结果为本机模拟端回执。

2. 先启动原版 WorkBuddy，再双击 02-WorkBuddy-Browser.cmd
   在 WorkBuddy 打开右侧面板，在内置浏览器地址栏输入窗口当次打印的完整本机网址。
   地址每次不同，10 分钟内有效。只在本机测试页自动运行六个合成样例。
   网关核对 Windows 发起进程、签名、版本目录和登录会话。
   页面应显示两次“已收回执”和四次“已阻断”，窗口应显示每次的上游请求与字节数。
   在独立浏览器中打开会被拒绝。不要把这个网址发给对话框或外部模型。
   如出现 INCOMPLETE，关闭本次复验窗口，重新启动并使用新的地址。
   本项是 WorkBuddy 内置浏览器发起的本机 HTTP 请求。未经过 WorkBuddy 云端 Agent。

3. 双击 03-Verify-Windows.cmd
   检查 WorkBuddy 签名和 Windows 身份、两种地址族的发送进程、非授信来源、
   无重定向记录的普通连接。filters_applied=0 表示没有写入过滤器。
   非管理员可能看到 access_denied。driver_unavailable 表示真实 WFP 重定向不可用。

4. 双击 04-Verify-Notice.cmd
   在当前桌面检查提示位置、详情和关闭。检查只操作本程序创建的合成提示。
   notice_closed 和紧随其后的 retry 两行都应为 0 字节。工具回填还会弹出一次提示。
   自动化使用时可给以上各命令加 --no-pause。

所有结果都不代表系统级强制接管，不能据此向真实服务发送任何秘密或个人资料。
