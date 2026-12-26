use easytier::proto::api::manage::NetworkInstanceRunningInfo;
use prost::Message;

#[allow(dead_code)]
mod schema {
    include!(concat!(env!("OUT_DIR"), "/legacy_status_schema.rs"));
}

pub(crate) fn to_json(info: &NetworkInstanceRunningInfo) -> Result<String, String> {
    let wire = info.encode_to_vec();
    let legacy = schema::api::manage::NetworkInstanceRunningInfo::decode(wire.as_slice())
        .map_err(|error| error.to_string())?;
    serde_json::to_string(&legacy).map_err(|error| error.to_string())
}
