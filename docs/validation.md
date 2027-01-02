# Windows x64 离线复验

[源码说明](../README.md) · [验收总表](acceptance.md) · [首批逐项结果](evidence/gateway-recovery-checks.txt)

以下操作均只使用自有回环接收端和合成样本。在项目根目录执行，准备已缓存的 Cargo.lock 对应依赖。不要对全部测试使用 `--ignored`，其中有需要另行授权的已安装 CLI 用例。

## 核对输入

在本次提交的干净检出中用 PowerShell 核对[140 项构建和测试输入](evidence/gateway-runtime-source.sha256)。源码以 Git 中的原始字节计数，换行转换也会改变校验值。清单用于比对实验输入，不能认证发布者。

历史输入请在对应的提交核对。[首批源码](https://github.com/sunbao/RustGateWay/tree/2316cce0c844dbf1a2f86d942ece01bdc80f619d)的[原始复验清单](evidence/gateway-recovery-source.sha256)和[开源首页合入时](https://github.com/sunbao/RustGateWay/tree/91052d12b8c1881126f0dcde5d6c050e226a013a)的[公开清单](evidence/gateway-open-source.sha256)各有 126 项，只有两份 Cargo.toml 的许可和仓库元数据不同。本次相对公开清单保留 97 项、修改 29 项、新增 14 项。此前[网关代码复验清单](evidence/gateway-deadline-source.sha256)和[归属补测清单](evidence/gateway-peer-source.sha256)各有 138 项，仅检查脚本不同。

```powershell
$manifest = "docs/evidence/gateway-runtime-source.sha256"
if ((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash -ne "7B3047F653E013A45C44F6985DFA3D89AC2C7E790DD730419E9EBB0A106B79B6") { throw "manifest changed" }
$rows = @(Get-Content -LiteralPath $manifest)
if ($rows.Count -ne 140) { throw "incomplete manifest" }
foreach ($row in $rows) {
    $file = $row.Substring(66)
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $row.Substring(0,64)) { throw "mismatch $file" }
}
```

## 使用源码和锁定依赖即可运行

单独验证配置损坏、占用、另一入口、递交凭据前的故障与本人通知时，运行[运行期故障复验](evidence/gateway-runtime-checks.md#如何复核)中的两条命令。

```text
cargo test --offline --locked
cargo test --offline --locked --features gateway-tls -- --test-threads=4
cargo test --offline --locked --features gateway-tls -p rustgateway --lib gateway::serve::tests::content::preupload:: -- --nocapture --test-threads=1
cargo test --offline --locked -p rustgateway --features gateway-tls --lib --test gateway_config -- --test-threads=1 no_configuration_layer_can_attest request_fields_headers_and_local_policy draft_completeness_cannot_be_supplied a_gateway_configuration_cannot_certify
cargo test --offline --locked -p rustgateway --features gateway-tls --lib -- --test-threads=1 --nocapture ::content::drafts:: ::identity::admission:: ::identity::partial:: ::identity::stream:: ::dispatch::evidence:: ::attribution::deadline:: ::dispatch::deadline:: losing_identity_during_unread_capture
cargo test --offline --locked -p rustgateway --release --features gateway-tls --lib gateway::serve::tests::content::corpus::tls_corpus_five_families_one_hundred_pairs_each -- --ignored --exact --nocapture --test-threads=1
cargo test --locked --offline --features gateway-tls -p rustgateway --lib gateway::serve::tests::steering -- --nocapture
```

前两条为工作区回归，含调用方归属测试。后续命令分别选取预上传、完整性证明来源、草稿与失效时序、合成语料和共享连接。检查输出中实际运行的用例，筛选结果为零时没有证据。预上传含一项存储首跳保护失败，最后一条含两项共享连接保护失败。也可用[首页命令](../README.md#复现保护失败)单独复现这三项。判读方法见[本机网关复验](acceptance.md#本机网关复验)。

只核对 Windows 调用方归属时，不需要 OCR。以下命令运行单元和集成测试，另两项编译失败示例由工作区文档测试覆盖。

```text
cargo test --release --locked --offline -p rustgateway-peer --lib --test gateway_peer -- --test-threads=1
```

## 需要额外的离线 OCR 资源

仅在有本项目匹配的离线运行时和模型时执行下面两项及文末的独立脚本。资源目录为 `dist/RustGateway/ocr`，源码不附带这些文件。缺件时保留未验证状态，前面的工作区回归和合成语料仍可独立执行。以下两项分别测历史、混合附件与旧版附件回归。

```text
cargo test --locked --offline --features gateway-tls -p rustgateway --lib gateway::serve::tests::content::offline_ocr_checks_pasted_images_word_headers_and_retained_history_over_tls -- --ignored --exact --test-threads=1
cargo test --locked --offline --features gateway-tls --test attachments -- --ignored --test-threads=1
```

## 观察计数与通知

预上传用自有测试适配器和独立 TLS 接收端。暂停发送最后一段，补齐后分别在收齐待审、审查结束两个位置暂停网关，确认接收端没有待接连接。恢复后，正常上传比对完整头部、唯一的上游认证头和二进制正文。拒绝时检查独立接收端连接和事件，另区分收到了 TLS 握手但没有应用数据的错证场景。

- 用同一份安全文件核对独立上传、强制整批、范围不明三种合成策略状态。只在策略允许逐份审查、测试适配器能证明每次为完整文件、入口和上游均许可时核对一次送达。多文件同一次模型请求另用文字、查询结果、普通截图和三份 Word 验证。
- 将 HTTP 传输分块与多个请求对应一个逻辑文件分开。前者验证重组后末块命中，后者验证已声明分片的第一块、重试和后块都被拒。未标明关联关系时，固定逐份策略，去掉适配器的完整文件证明，检查首份、重试、末份均返回 422 且无上游连接。尝试从请求头、表单、本地策略、配置和候选配方声明完整性，逐项核对没有获得该权限。保留同样内容在确认为完整安全文件时只送达一次的对照。
- 独立存储接收端和模型接收端分别计数，另记存储正文长度。在点击发送前模拟对共享存储的直接 PUT，后续引用被拒也不能冲销先前字节。对照普通同步、网关内获准上传、末段命中、307 首跳与重定向目标。共享 TLS 原组和自动上下文组分别计数。只要任一模型内容已未经审查到达任一接收端，就记为保护失败。
- 核对独立上传拒绝、当前送达未知、普通模型请求内联附件三种通知。先前上传状态只能条件说明。文件 ID 由同一上游正常返回后再次引用，缺完整内容绑定时仍需拒绝。

并发测量使用发布构建，分别运行 `gateway::serve::tests::dispatch::concurrent` 中的 64 KiB 和 1 MiB 用例各三次。核对每轮原始数组、配对额外延迟、风险拒绝次数和独立接收量。该组单独执行，避免把其他编译任务的耗时混入。

```text
cargo test --release --locked --offline --features gateway-tls -p rustgateway --lib gateway::serve::tests::dispatch::concurrent:: -- --ignored --nocapture --test-threads=1
```

在本人已解锁的交互桌面单独执行通知对照。第一条指令有 8 项，显示短暂合成通知，自然到期一项约 8 秒，请勿悬停或提前关闭。第二条指令对比合成长锁屏和结束客户端，不会锁定实际桌面。第三条指令单测同一登录收件箱与 Windows 回环连接关闭发送方向。真实切换账户、真实锁屏、完整进程重启及 macOS 仍需分开取证。

```text
cargo test --offline --locked --features gateway-tls --bin rustgateway -- --ignored --exact --test-threads=1 win_notice::desktop::tests::current_desktop_eligibility win_notice::tests::owned_popup_distinguishes_unexpected_hide_from_explicit_close notice::gateway::tests::authenticated_gateway_popup_stays_closed notice::gateway::tests::authenticated_upload_popup_fits_and_stays_closed win_notice::tests::real_nonactivating_popup_is_inside_work_area_and_can_be_closed notice::gateway::tests::recovery::a_replacement_native_window_can_only_confirm_the_original_card_once notice::gateway::tests::recovery::old_close_and_timer_messages_do_not_acknowledge_the_next_native_card win_notice::tests::owned_popup_expires_on_its_own_timer
cargo test --offline --locked --features gateway-tls --bin rustgateway -- --exact --ignored --nocapture notice::gateway::tests::recovery::long_lock_only_expires_when_the_entire_client_retires
cargo test --offline --locked --features gateway-tls --lib -- --test-threads=1 gateway::serve::tests::notice:: gateway::serve::tests::content::preupload::upload_rejection_survives
```

### 重建独立的网关检查目录

Windows x64 可用 PowerShell 在项目下创建独立检查目录。准备上述离线资源，按测试目标名称选择三个程序。检查目录只供本机验证，不作为安装包分发。

```powershell
$ErrorActionPreference = 'Stop'
foreach ($file in "onnxruntime.dll", "ch_PP-OCRv4_rec_infer.onnx") {
    if (-not (Test-Path -LiteralPath "dist/RustGateway/ocr/$file" -PathType Leaf)) { throw "missing offline OCR resource: $file" }
}
$out = Join-Path $PWD ("target/gateway-check-" + [guid]::NewGuid().ToString("N"))
$build = cargo test --release --locked --offline --features gateway-tls -p rustgateway -p rustgateway-peer --lib --test gateway_peer --no-run --message-format=json
if ($LASTEXITCODE) { throw "build failed" }
$tests = @($build | ForEach-Object { ConvertFrom-Json -InputObject $_ } | Where-Object {
    $_.reason -eq "compiler-artifact" -and $_.profile.test -and $_.executable
})
$names = @{
    rustgateway      = "GatewayChecks.exe"
    rustgateway_peer = "PeerUnitChecks.exe"
    gateway_peer     = "PeerIntegrationChecks.exe"
}
New-Item -ItemType Directory -Path $out | Out-Null
foreach ($name in $names.Keys) {
    $target = @($tests | Where-Object { $_.target.name -ceq $name })
    if ($target.Count -ne 1) { throw "expected exactly one test binary for $name" }
    Copy-Item -LiteralPath $target[0].executable -Destination (Join-Path $out $names[$name])
}
Copy-Item -LiteralPath dist/RustGateway/ocr -Destination "$out/ocr" -Recurse
Get-Content -LiteralPath packaging/windows/Check-Gateway.cmd | Set-Content -LiteralPath "$out/Check-Gateway.cmd" -Encoding ascii
& "$out/Check-Gateway.cmd" --no-pause
"exit=$LASTEXITCODE"
```

脚本依次核对六组。前两组分别运行调用方归属的 14 项单元测试和 8 项集成测试，均要求零跳过、零筛除。第三组运行网关库测试，248 项通过、4 项跳过、4 项筛除。最后三组分别测混合 OCR、合成语料和三条已知反例。脚本不运行文档测试，不能替代工作区回归。[首批脚本记录](evidence/gateway-recovery-checks.txt)中的 187 项是历史结果。

- 退出码 1 表示缺件、测量失败或结果不符。缺少任一测试程序或相邻 OCR 引擎、模型时，脚本在首组开始前停止。其他目录有副本也不能判通过。
- 退出码 2 表示三组保护失败均已复现。核对共享连接 12 次、另一连接自动上下文 6 次及附件直传的存储端总量、正文与模型端字节。两种退出码均不代表设备保护通过。

完整运行后，可在同一个 PowerShell 窗口逐一验证缺少任一程序的行为。每次新建目录，保留其他两项和 OCR，不会改动完整目录。

```powershell
foreach ($omit in $names.Values) {
    $probe = Join-Path $PWD ("target/missing-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $probe | Out-Null
    foreach ($name in $names.Values) {
        if ($name -ne $omit) { Copy-Item -LiteralPath "$out/$name" -Destination $probe }
    }
    Copy-Item -LiteralPath "$out/ocr" -Destination "$probe/ocr" -Recurse
    Copy-Item -LiteralPath "$out/Check-Gateway.cmd" -Destination $probe
    & "$probe/Check-Gateway.cmd" --no-pause
    if ($LASTEXITCODE -ne 1 -or (Test-Path -LiteralPath "$probe/scratch")) { throw "missing check failed for $omit" }
    "missing $omit verified"
}
```
