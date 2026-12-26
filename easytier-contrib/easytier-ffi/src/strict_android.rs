use std::{collections::BTreeMap, ptr, sync::Arc};

use easytier::{
    common::config::{ConfigFileControl, ConfigLoader, TomlConfigLoader},
    proto::api::manage::NetworkInstanceRunningInfoMap,
};
use jni::{
    JNIEnv,
    objects::{JObject, JString},
    sys::{jint, jstring},
};
use once_cell::sync::Lazy;

use crate::state::FfiContext;

// Separate manager, runtime and mutation hooks keep the manual VPN ABI
// from observing, attaching a TUN to, or stopping strict stream instances.
static STRICT_CONTEXT: Lazy<FfiContext> = Lazy::new(|| FfiContext::new(Arc::new(())));

fn strict_config(config: &str) -> Result<TomlConfigLoader, String> {
    let config = TomlConfigLoader::new_from_str(config)
        .map_err(|_| "Invalid strict network configuration".to_owned())?;
    let flags = config.get_flags();
    if !flags.no_tun || !flags.p2p_only || !flags.enable_encryption || !flags.disable_relay_data {
        return Err("Strict direct transport requires encryption, no TUN, and no relay".to_owned());
    }

    if !config.get_experimental_strict_data().is_some_and(|policy| {
        policy.advertise_v1 && policy.require_v1 && !policy.expected_peer_keys.is_empty()
    }) {
        return Err("Strict direct transport requires v1 and enrolled peer keys".to_owned());
    }

    Ok(config)
}

fn read_string(env: &mut JNIEnv, value: &JString) -> Result<String, String> {
    let value: String = env
        .get_string(value)
        .map_err(|_| "Invalid strict network argument".to_owned())?
        .into();
    if value.is_empty() || value.contains('\0') {
        return Err("Invalid strict network argument".to_owned());
    }
    Ok(value)
}

fn report_status(env: &mut JNIEnv, result: Result<(), String>) -> jint {
    match result {
        Ok(()) => 0,
        Err(error) => {
            let _ = env.throw_new("java/lang/RuntimeException", error);
            -1
        }
    }
}

fn report_json(env: &mut JNIEnv, result: Result<String, String>) -> jstring {
    match result.and_then(|value| {
        env.new_string(value)
            .map(|value| value.into_raw())
            .map_err(|_| "Failed to create strict network JSON string".to_owned())
    }) {
        Ok(value) => value,
        Err(error) => {
            let _ = env.throw_new("java/lang/RuntimeException", error);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_easytier_jni_StrictEasyTierJNI_strictDataVersion(
    _env: JNIEnv,
    _this: JObject,
) -> jint {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_easytier_jni_StrictEasyTierJNI_runNetworkInstance(
    mut env: JNIEnv,
    _this: JObject,
    config: JString,
) -> jint {
    let result = read_string(&mut env, &config)
        .and_then(|config| strict_config(&config))
        .and_then(|config| {
            let context = &*STRICT_CONTEXT;
            context
                .runtime
                .block_on(
                    context
                        .process_management
                        .run_owned_network_instance(config, ConfigFileControl::STATIC_CONFIG),
                )
                .map(|_| ())
                .map_err(|_| "Failed to start strict network instance".to_owned())
        });
    report_status(&mut env, result)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_easytier_jni_StrictEasyTierJNI_deleteNetworkInstance(
    mut env: JNIEnv,
    _this: JObject,
    instance_name: JString,
) -> jint {
    let result = read_string(&mut env, &instance_name).and_then(|name| {
        let context = &*STRICT_CONTEXT;
        context
            .runtime
            .block_on(
                context
                    .process_management
                    .delete_owned_network_instances_by_name(vec![name]),
            )
            .map(|_| ())
            .map_err(|_| "Failed to stop strict network instance".to_owned())
    });
    report_status(&mut env, result)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_easytier_jni_StrictEasyTierJNI_collectNetworkInfos(
    mut env: JNIEnv,
    _this: JObject,
    max_length: jint,
) -> jstring {
    let limit = max_length.max(0) as usize;
    let manager = &STRICT_CONTEXT.manager;
    let result = manager
        .collect_network_infos_sync()
        .map_err(|_| "Failed to collect strict network information".to_owned())
        .and_then(|info| {
            let mut response = NetworkInstanceRunningInfoMap::default();
            for (instance, info) in info
                .into_iter()
                .filter_map(|(id, info)| manager.instance(id).map(|instance| (instance, info)))
                .take(limit)
            {
                response
                    .map
                    .insert(instance.instance_name().to_owned(), info);
            }
            serde_json::to_string(&response)
                .map_err(|_| "Failed to encode strict network information".to_owned())
        });
    report_json(&mut env, result)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_easytier_jni_StrictEasyTierJNI_listInstances(
    mut env: JNIEnv,
    _this: JObject,
    max_length: jint,
) -> jstring {
    let limit = max_length.max(0) as usize;
    let manager = &STRICT_CONTEXT.manager;
    let instances: BTreeMap<_, _> = manager
        .instance_ids()
        .iter()
        .filter_map(|id| {
            manager
                .instance(*id)
                .map(|instance| (instance.instance_name().to_owned(), id.to_string()))
        })
        .collect();
    let instances: BTreeMap<_, _> = instances.into_iter().take(limit).collect();
    let result = serde_json::to_string(&instances)
        .map_err(|_| "Failed to encode strict network instance list".to_owned());
    report_json(&mut env, result)
}
