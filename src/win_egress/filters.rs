//! Resolve the conditions against the local BFE before opening a trial.
//! Check the V4/V6 data types and callback field indices, not just OS version.
use super::*;

#[derive(Clone, Copy)]
pub(super) struct Family {
    pub af: u16,
    pub redirect: GUID,
    pub authorize: GUID,
    pub layer_id: u16,
    pub key: GUID,
}

pub(super) const FAMILIES: [Family; 2] = [
    Family {
        af: 2,
        redirect: FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
        authorize: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        layer_id: 66,
        key: V4,
    },
    Family {
        af: 23,
        redirect: FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
        authorize: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        layer_id: 67,
        key: V6,
    },
];

impl Engine {
    fn layer_matches(&self, family: Family, redirect: bool) -> io::Result<()> {
        let layer = if redirect {
            family.redirect
        } else {
            family.authorize
        };
        let mut ptr = null_mut();
        // SAFETY: WFP allocates the layer and the referenced array in one call.
        // All field access ends before releasing the parent allocation.
        let matches = unsafe {
            let rc = FwpmLayerGetByKey0(self.0, &layer, &mut ptr);
            if rc != 0 || ptr.is_null() {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }
            let found = &*ptr;
            let ok =
                if found.field.is_null() || found.numFields > 512 || !same(found.layerKey, layer) {
                    false
                } else {
                    let fields = std::slice::from_raw_parts(found.field, found.numFields as usize);
                    let field = |id: GUID, kind: FWP_DATA_TYPE| {
                        fields.iter().position(|f| {
                            f.dataType == kind && !f.fieldKey.is_null() && same(*f.fieldKey, id)
                        })
                    };
                    let app = field(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE);
                    let flags = field(FWPM_CONDITION_FLAGS, FWP_UINT32);
                    if redirect {
                        found.layerId == family.layer_id
                            && app == Some(0)
                            && field(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8) == Some(5)
                            && field(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16) == Some(8)
                            && flags == Some(9)
                    } else {
                        app.is_some() && flags.is_some()
                    }
                };
            free_wfp(ptr);
            ok
        };
        if matches {
            Ok(())
        } else {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    pub(super) fn validate_layers(&self) -> io::Result<()> {
        for family in FAMILIES {
            self.layer_matches(family, true)?;
            self.layer_matches(family, false)?;
        }
        Ok(())
    }
}

pub(super) const SUBLAYER: GUID = GUID::from_u128(0x3064c62a_a29c_4f15_a895_7dafbb65a3a8);

fn condition(
    key: GUID,
    kind: FWP_DATA_TYPE,
    data: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: data,
        },
    }
}

/// All pointed-to storage is owned by this stack frame for the duration of
/// the synchronous visitor. Never return a native filter by value.
pub(super) fn visit(
    app: &[u8],
    family: Family,
    port: u16,
    mut consume: impl FnMut(&FWPM_FILTER0) -> io::Result<()>,
) -> io::Result<()> {
    if port < 1024 || !decision::image_matches(app) || !matches!(family.af, 2 | 23) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut name: Vec<u16> = "RustGateway WorkBuddy trial\0".encode_utf16().collect();
    let mut provider = PROVIDER;
    let mut bytes = app.to_vec();
    let mut blob = FWP_BYTE_BLOB {
        size: bytes.len() as u32,
        data: bytes.as_mut_ptr(),
    };
    let identity = condition(
        FWPM_CONDITION_ALE_APP_ID,
        FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_VALUE0_0 {
            byteBlob: &mut blob,
        },
    );
    let mut external = condition(
        FWPM_CONDITION_FLAGS,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_0 {
            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
        },
    );
    external.matchType = FWP_MATCH_FLAGS_NONE_SET;
    let mut direct = [identity, external];
    let mut gate = [
        identity,
        condition(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 { uint8: 6 },
        ),
        condition(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 {
                uint16: route::PORT,
            },
        ),
        external,
    ];
    let mut rule = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        },
        layerKey: family.authorize,
        subLayerKey: SUBLAYER,
        providerKey: &mut provider,
        filterCondition: direct.as_mut_ptr(),
        numFilterConditions: direct.len() as u32,
        action: FWPM_ACTION0 {
            r#type: FWP_ACTION_BLOCK,
            ..Default::default()
        },
        ..Default::default()
    };
    // Any unredirected non-loopback connection from this image, including
    // QUIC, must be blocked. Never install a broad allow for the image.
    consume(&rule)?;
    rule.layerKey = family.redirect;
    rule.filterCondition = gate.as_mut_ptr();
    rule.numFilterConditions = gate.len() as u32;
    rule.action = FWPM_ACTION0 {
        r#type: FWP_ACTION_CALLOUT_TERMINATING,
        Anonymous: FWPM_ACTION0_0 {
            calloutKey: family.key,
        },
    };
    rule.Anonymous = FWPM_FILTER0_0 {
        rawContext: route::owner(std::process::id(), port),
    };
    consume(&rule)
}

/// Exercise the same native builder as the trial. The visitor has no engine
/// handle, installs no filters, and never starts a listener.
pub(super) fn dry_run(app: &[u8]) -> io::Result<usize> {
    let mut count = 0;
    for f in FAMILIES {
        visit(app, f, 50000, |rule| {
            let allowed = match rule.action.r#type {
                FWP_ACTION_BLOCK => {
                    same(rule.layerKey, f.authorize) && rule.numFilterConditions == 2
                }
                FWP_ACTION_CALLOUT_TERMINATING => {
                    same(rule.layerKey, f.redirect)
                        && rule.numFilterConditions == 4
                        && rule.flags & FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED == 0
                }
                _ => false,
            };
            if !allowed {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if rule.action.r#type == FWP_ACTION_CALLOUT_TERMINATING {
                // Exercise the exact kernel decision with a reserved example
                // address. These bytes never become a socket destination.
                let mut address = [0u8; 128];
                address[..2].copy_from_slice(&f.af.to_le_bytes());
                address[2..4].copy_from_slice(&443u16.to_be_bytes());
                if f.af == 2 {
                    address[4..8].copy_from_slice(&[192, 0, 2, 12]);
                } else {
                    address[8..12].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
                    address[23] = 12;
                }
                // SAFETY: this visitor handles only the raw-context variant.
                let destination = unsafe { rule.Anonymous.rawContext };
                let example = decision::Connect {
                    app_id: app,
                    family: f.af,
                    tcp: true,
                    remote: &address,
                    source_pid: if std::process::id() == 8 { 12 } else { 8 },
                    destination,
                    filter_id: 10,
                };
                let (receipt, local) =
                    decision::prepare(&example).ok_or(io::ErrorKind::InvalidData)?;
                if !receipt.valid(route::owner(std::process::id(), 50000), 10, f.af)
                    || local[2..4] != 50000u16.to_be_bytes()
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            count += 1;
            Ok(())
        })?;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn image(name: &str) -> Vec<u8> {
        format!(r"\device\harddiskvolume3\workbuddy\versions\5.13.2\{name}")
            .encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn native_rules_refuse_an_unrelated_app_even_if_the_ui_supplied_an_id() {
        assert!(dry_run(&image("another.exe")).is_err());
        assert!(dry_run(&[]).is_err());
        assert_eq!(dry_run(&image("WorkBuddy-app.exe")).unwrap(), 4);
    }

    #[test]
    fn native_filters_only_redirect_tcp_443_and_close_the_direct_exit_for_this_image() {
        let app = image("WorkBuddy-app.exe");
        for family in FAMILIES {
            let mut seen = [false; 2];
            visit(&app, family, 52110, |rule| {
                assert_eq!(
                    rule.flags & FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED,
                    0
                );
                // SAFETY: the builder's callback borrows the live native objects.
                unsafe {
                    let conditions = std::slice::from_raw_parts(
                        rule.filterCondition,
                        rule.numFilterConditions as usize,
                    );
                    let first = conditions[0];
                    assert!(same(first.fieldKey, FWPM_CONDITION_ALE_APP_ID));
                    assert_eq!(first.matchType, FWP_MATCH_EQUAL);
                    assert_eq!(first.conditionValue.r#type, FWP_BYTE_BLOB_TYPE);
                    let blob = &*first.conditionValue.Anonymous.byteBlob;
                    assert_eq!(
                        std::slice::from_raw_parts(blob.data, blob.size as usize),
                        app
                    );
                    let flags = conditions.last().unwrap();
                    assert!(same(flags.fieldKey, FWPM_CONDITION_FLAGS));
                    assert_eq!(flags.matchType, FWP_MATCH_FLAGS_NONE_SET);
                    assert_eq!(
                        flags.conditionValue.Anonymous.uint32,
                        FWP_CONDITION_FLAG_IS_LOOPBACK
                    );
                    match rule.action.r#type {
                        FWP_ACTION_BLOCK => {
                            assert!(same(rule.layerKey, family.authorize));
                            assert_eq!(conditions.len(), 2);
                            seen[0] = true;
                        }
                        FWP_ACTION_CALLOUT_TERMINATING => {
                            assert!(same(rule.layerKey, family.redirect));
                            assert!(same(rule.action.Anonymous.calloutKey, family.key));
                            assert_eq!(conditions.len(), 4);
                            assert!(same(conditions[1].fieldKey, FWPM_CONDITION_IP_PROTOCOL));
                            assert_eq!(conditions[1].conditionValue.Anonymous.uint8, 6);
                            assert!(same(conditions[2].fieldKey, FWPM_CONDITION_IP_REMOTE_PORT));
                            assert_eq!(conditions[2].conditionValue.Anonymous.uint16, 443);
                            assert_eq!(
                                rule.Anonymous.rawContext,
                                route::owner(std::process::id(), 52110)
                            );
                            seen[1] = true;
                        }
                        _ => panic!("no allow action belongs here"),
                    }
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, [true; 2]);
        }
    }
}
