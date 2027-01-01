#!/bin/bash
# Prepare a containing app + system extension. Never sign, install, enable,
# edit an application's preferences, or modify the system trust store.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
usage() {
    printf '%s\n' 'Usage: bash macos/build.sh [--metadata] TEAMID1234 com.example.RustGateway' >&2
    exit 2
}
mode=build
if [[ "$#" -eq 3 && "$1" == --metadata ]]; then mode=metadata; shift; fi
[[ "$#" -eq 2 ]] || usage
team="$1"
app="$2"
[[ $team =~ ^[A-Z0-9]{10}$ ]] || usage
[[ $app =~ ^[A-Za-z][A-Za-z0-9-]*(\.[A-Za-z][A-Za-z0-9-]*)+$ ]] || usage
[[ "$app" != com.apple.* && "$app" != *.Filter ]] || usage
ext="$app.Filter"
group="$team.$app"
if [[ "$mode" == build ]]; then
    if [[ "$(uname -s)" != Darwin ]]; then
        echo "Native linking requires macOS and Xcode." >&2
        exit 1
    fi
    export MACOSX_DEPLOYMENT_TARGET=13.3
    export CARGO_TARGET_DIR="$PWD/target/macos-native"
    cargo build --locked --manifest-path macos/Cargo.toml --release --bins
fi
mkdir -p target
out="$(mktemp -d "$PWD/target/RustGatewayNE.XXXXXXXX")"
host="$out/RustGateway.app/Contents"
provider="$host/Library/SystemExtensions/$ext.systemextension/Contents"
mkdir -p "$host/MacOS" "$provider/MacOS"
begin() {
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
        '<plist version="1.0"><dict>'
}
end() {
    printf '%s\n' '</dict></plist>'
}
info() {
    begin
    cat <<EOF
<key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
<key>CFBundleExecutable</key><string>$1</string>
<key>CFBundleIdentifier</key><string>$2</string>
<key>CFBundleName</key><string>$1</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundlePackageType</key><string>$3</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>13.3</string>
EOF
    if [[ "$3" == SYSX ]]; then
        cat <<EOF
<key>NetworkExtension</key><dict>
    <key>NEMachServiceName</key><string>$group.service</string>
    <key>NEProviderClasses</key><dict>
        <key>com.apple.networkextension.app-proxy</key><string>RustGatewayProvider</string>
    </dict>
</dict>
EOF
    else
        cat <<EOF
<key>NSSystemExtensionUsageDescription</key>
<string>在发送前审查指定应用对已批准服务的请求，并阻断未通过检查的内容。</string>
<key>LSUIElement</key><true/>
EOF
    fi
    end
}
entitlements() {
    begin
    cat <<EOF
<key>com.apple.application-identifier</key><string>$team.$1</string>
<key>com.apple.developer.team-identifier</key><string>$team</string>
<key>com.apple.security.application-groups</key><array><string>$group</string></array>
<key>com.apple.developer.networking.networkextension</key>
<array><string>app-proxy-provider-systemextension</string></array>
EOF
    if [[ "$1" == "$app" ]]; then
        echo '<key>com.apple.developer.system-extension.install</key><true/>'
    else
        echo '<key>com.apple.security.app-sandbox</key><true/>'
        echo '<key>com.apple.security.network.client</key><true/>'
    fi
    end
}
info RustGateway "$app" APPL > "$host/Info.plist"
info RustGatewayNE "$ext" SYSX > "$provider/Info.plist"
entitlements "$app" > "$out/app.entitlements"
entitlements "$ext" > "$out/provider.entitlements"
if [[ "$mode" == build ]]; then
    /usr/bin/plutil -lint "$host/Info.plist" "$provider/Info.plist" "$out/"*.entitlements
    /usr/bin/install -m 755 "$CARGO_TARGET_DIR/release/control" "$host/MacOS/RustGateway"
    /usr/bin/install -m 755 "$CARGO_TARGET_DIR/release/RustGatewayNE" "$provider/MacOS/RustGatewayNE"
    echo 'Unsigned bundle only. No profiles, activation, proxy or trust changes.' >&2
else
    echo 'Metadata only. No executables or activation.' >&2
fi
printf '%s\n' "$out"
