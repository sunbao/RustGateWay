//! macOS containing-app entry. Runs only inside its own bundle. The OS
//! supplies the user-approval prompts. No certificate or key store changes.
use block2::RcBlock;
use dispatch2::{DispatchQueue, dispatch_main};
use objc2::{AnyThread, define_class, msg_send, rc::Retained, runtime::ProtocolObject};
use objc2_foundation::{
    NSArray, NSBundle, NSError, NSObject, NSObjectProtocol, NSString, ns_string,
};
use objc2_network_extension::{NETransparentProxyManager as Manager, NETunnelProviderProtocol};
use objc2_system_extensions::{
    OSSystemExtensionManager, OSSystemExtensionProperties as Properties,
    OSSystemExtensionReplacementAction as Replacement, OSSystemExtensionRequest as Request,
    OSSystemExtensionRequestDelegate, OSSystemExtensionRequestResult as Outcome,
};
use std::{
    io::{self, IsTerminal},
    process::exit,
};

fn failed() -> ! {
    eprintln!("操作未完成。请核对签名、配置、系统授权与扩展状态。");
    exit(1)
}
fn done(msg: &str) -> ! {
    println!("{msg}");
    exit(0)
}

define_class!(
    // SAFETY: delegate has no instance variables and follows the native protocol.
    #[unsafe(super = NSObject)]
    #[name = "RustGatewayActivationDelegate"]
    struct Delegate;
    unsafe impl NSObjectProtocol for Delegate {}
    unsafe impl OSSystemExtensionRequestDelegate for Delegate {
        #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
        unsafe fn request_action_for_replacing_extension_with_extension(
            &self,
            _request: &Request,
            _old: &Properties,
            _candidate: &Properties,
        ) -> Replacement {
            // Never replace a previously authorized build automatically.
            Replacement::Cancel
        }
        #[unsafe(method(requestNeedsUserApproval:))]
        unsafe fn request_needs_user_approval(&self, _request: &Request) {
            println!("macOS 正在等待设备所有者批准系统扩展。当前未确认接管。");
        }
        #[unsafe(method(request:didFinishWithResult:))]
        unsafe fn request_did_finish_with_result(&self, _request: &Request, result: Outcome) {
            if result == Outcome::Completed {
                done("系统扩展请求完成，尚未核实网络保护。");
            }
            if result == Outcome::WillCompleteAfterReboot {
                done("系统要求重启后完成。当前未确认接管。");
            }
            failed()
        }
        #[unsafe(method(request:didFailWithError:))]
        unsafe fn request_did_fail_with_error(&self, _request: &Request, _error: &NSError) {
            failed()
        }
    }
);
fn extension(id: &NSString, install: bool) -> ! {
    // SAFETY: the bundle identifier comes only from our containing app.
    // Both request and delegate live on the stack until dispatch_main exits.
    unsafe {
        let request = if install {
            Request::activationRequestForExtension_queue(id, DispatchQueue::main())
        } else {
            Request::deactivationRequestForExtension_queue(id, DispatchQueue::main())
        };
        let delegate: Retained<Delegate> = msg_send![Delegate::alloc(), init];
        request.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        OSSystemExtensionManager::sharedManager().submitRequest(&request);
        dispatch_main()
    }
}
fn identifier(manager: &Manager) -> Option<String> {
    // SAFETY: validate class before downcasting the protocol object.
    unsafe {
        let config = manager.protocolConfiguration()?;
        let protocol = config.downcast_ref::<NETunnelProviderProtocol>()?;
        Some(protocol.providerBundleIdentifier()?.to_string())
    }
}
fn enable(manager: Retained<Manager>, identifier: String) {
    // SAFETY: target was either newly allocated or checked for exclusive
    // ownership. The nested completion retains it for save, reload and start.
    unsafe {
        if manager.protocolConfiguration().is_none() {
            let proto = NETunnelProviderProtocol::new();
            proto.setProviderBundleIdentifier(Some(&NSString::from_str(&identifier)));
            proto.setServerAddress(Some(ns_string!("RustGateway")));
            manager.setProtocolConfiguration(Some(&proto));
        }
        manager.setLocalizedDescription(Some(ns_string!("RustGateway · Single service review")));
        manager.setEnabled(true);
        let saved = manager.clone();
        let finish = RcBlock::new(move |err: *mut NSError| {
            if !err.is_null() {
                failed();
            }
            let loaded = saved.clone();
            let expected = identifier.clone();
            let reload = RcBlock::new(move |err: *mut NSError| {
                if !err.is_null()
                    || self::identifier(&loaded).as_deref() != Some(&expected)
                    || !loaded.isEnabled()
                    || loaded.connection().startVPNTunnelAndReturnError().is_err()
                {
                    failed();
                }
                done("已请求启用单服务审查。须在设备上另外验证授权、正常回执和阻断。");
            });
            saved.loadFromPreferencesWithCompletionHandler(&reload);
        });
        manager.saveToPreferencesWithCompletionHandler(Some(&finish));
    }
}
fn profile(cmd: String, ours: String) -> ! {
    let loaded = RcBlock::new(move |items: *mut NSArray<Manager>, err: *mut NSError| {
        if !err.is_null() {
            failed();
        }
        // SAFETY: both arguments are only used during the callback.
        let list = unsafe { items.as_ref() }.unwrap_or_else(|| failed());
        if list.len() > 1 {
            failed();
        }
        let existing = if list.is_empty() {
            None
        } else {
            Some(list.objectAtIndex(0))
        };
        let id = existing.as_ref().and_then(|m| identifier(m));
        let ids = if existing.is_some() {
            vec![id.as_deref()]
        } else {
            Vec::new()
        };
        if super::selection(&ours, &ids, cmd == "enable").is_none() {
            failed();
        }
        // SAFETY: the selection above fails closed for unknown or ambiguous entries.
        unsafe {
            let manager = existing.unwrap_or_else(|| Manager::new());
            match cmd.as_str() {
                "enable" => enable(manager, ours.clone()),
                "stop" => {
                    manager.connection().stopVPNTunnel();
                    done("已请求停止。新连接可能直接访问原服务。");
                }
                "remove" => {
                    let completion = RcBlock::new(move |err: *mut NSError| {
                        if !err.is_null() {
                            failed();
                        }
                        done("已移除本应用的网络配置。");
                    });
                    manager.removeFromPreferencesWithCompletionHandler(Some(&completion));
                }
                _ => failed(),
            }
        }
    });
    // SAFETY: the OS retains the block until it provides preferences for our app.
    unsafe {
        Manager::loadAllFromPreferencesWithCompletionHandler(&loaded);
    }
    dispatch_main()
}

pub fn run() -> ! {
    std::panic::set_hook(Box::new(|_| eprintln!("操作中断，尚未确认网络保护。")));
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [cmd] = args.as_slice() else {
        done(
            "RustGateway macOS 联调工具。支持 activate、enable、stop、remove、deactivate。未执行变更。",
        )
    };
    let bundle = NSBundle::mainBundle()
        .bundleIdentifier()
        .unwrap_or_else(|| failed())
        .to_string();
    let terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
    if !terminal
        || !matches!(
            cmd.as_str(),
            "activate" | "enable" | "stop" | "remove" | "deactivate"
        )
    {
        failed();
    }
    println!(
        "此操作会改变系统扩展或单服务代理的状态，可能影响其他访问同一地址的软件。请先退出测试应用。"
    );
    println!("输入 {cmd} {bundle} 以确认。");
    let mut reply = String::new();
    if io::stdin().read_line(&mut reply).is_err() || !super::allowed(cmd, terminal, &bundle, &reply)
    {
        failed();
    }
    let ours = format!("{bundle}.Filter");
    match cmd.as_str() {
        "activate" | "deactivate" => extension(&NSString::from_str(&ours), cmd == "activate"),
        _ => profile(cmd.clone(), ours),
    }
}
