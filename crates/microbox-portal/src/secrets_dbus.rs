use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

use microbox_portal::secrets_crypto::SessionCipher;
use microbox_portal::secrets_store::SecretStore;
use tema_dbus::server::{
    CallContext, CallOutcome, ERR_FAILED, ERR_INVALID_ARGS, InterfaceHandler, ObjectServer,
    PropertyError,
};
use tema_dbus::wire::Value;

use crate::PortalState;

pub(crate) const SECRETS_BUS_NAME: &str = "org.freedesktop.secrets";
pub(crate) const SECRETS_SERVICE_PATH: &str = "/org/freedesktop/secrets";
pub(crate) const IFACE_SERVICE: &str = "org.freedesktop.Secret.Service";
pub(crate) const IFACE_SESSION: &str = "org.freedesktop.Secret.Session";
pub(crate) const IFACE_COLLECTION: &str = "org.freedesktop.Secret.Collection";
pub(crate) const IFACE_ITEM: &str = "org.freedesktop.Secret.Item";
pub(crate) const ERR_NOT_SUPPORTED: &str = "org.freedesktop.DBus.Error.NotSupported";
pub(crate) const ERR_NO_SESSION: &str = "org.freedesktop.Secret.Error.NoSession";
pub(crate) const ERR_NO_SUCH_OBJECT: &str = "org.freedesktop.Secret.Error.NoSuchObject";

const SESSION_PREFIX: &str = "/org/freedesktop/secrets/session/";
const COLLECTION_PREFIX: &str = "/org/freedesktop/secrets/collection/";
const ALIAS_PREFIX: &str = "/org/freedesktop/secrets/aliases/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SecretServerOp {
    ExportSession(String),
    ExportCollection(String),
    RemoveCollection(String),
    ExportAlias(String),
    RemoveAlias(String),
    ExportItem { col_id: String, item_id: String },
    RemoveItem { col_id: String, item_id: String },
}

pub(crate) struct SecretsRuntime {
    pub store: SecretStore,
    pub sessions: BTreeMap<String, SessionCipher>,
    pub next_session_id: u64,
    pub pending_ops: Vec<SecretServerOp>,
}

impl SecretsRuntime {
    pub(crate) fn new(store: SecretStore) -> Self {
        Self {
            store,
            sessions: BTreeMap::new(),
            next_session_id: 1,
            pending_ops: Vec::new(),
        }
    }
}

pub(crate) fn export_initial_secret_objects(
    server: &mut ObjectServer<PortalState>,
    rt: &SecretsRuntime,
) {
    server.at(SECRETS_SERVICE_PATH, IFACE_SERVICE, SecretServiceHandler);

    for col_id in rt.store.collection_ids() {
        server.at(
            collection_path(&col_id),
            IFACE_COLLECTION,
            SecretCollectionHandler {
                target: CollectionTarget::ById(col_id.clone()),
            },
        );
        if let Some(col) = rt.store.collection(&col_id) {
            for item_id in col.items.keys() {
                server.at(
                    item_path(&col_id, item_id),
                    IFACE_ITEM,
                    SecretItemHandler {
                        col_id: col_id.clone(),
                        item_id: item_id.clone(),
                    },
                );
            }
        }
    }

    for alias in rt.store.aliases().keys() {
        if rt.store.resolve_alias(alias).is_some() && is_valid_dbus_segment(alias) {
            server.at(
                alias_path(alias),
                IFACE_COLLECTION,
                SecretCollectionHandler {
                    target: CollectionTarget::ByAlias(alias.clone()),
                },
            );
        }
    }
}

pub(crate) fn flush_secret_ops(server: &mut ObjectServer<PortalState>, state: &mut PortalState) {
    let Some(rt) = state.secrets.as_mut() else {
        return;
    };
    if rt.pending_ops.is_empty() {
        return;
    }
    let ops = std::mem::take(&mut rt.pending_ops);
    for op in ops {
        match op {
            SecretServerOp::ExportSession(path) => {
                server.at(path, IFACE_SESSION, SecretSessionHandler);
            }
            SecretServerOp::ExportCollection(col_id) => {
                server.at(
                    collection_path(&col_id),
                    IFACE_COLLECTION,
                    SecretCollectionHandler {
                        target: CollectionTarget::ById(col_id),
                    },
                );
            }
            SecretServerOp::RemoveCollection(col_id) => {
                server.remove(&collection_path(&col_id), IFACE_COLLECTION);
            }
            SecretServerOp::ExportAlias(alias) => {
                server.at(
                    alias_path(&alias),
                    IFACE_COLLECTION,
                    SecretCollectionHandler {
                        target: CollectionTarget::ByAlias(alias),
                    },
                );
            }
            SecretServerOp::RemoveAlias(alias) => {
                server.remove(&alias_path(&alias), IFACE_COLLECTION);
            }
            SecretServerOp::ExportItem { col_id, item_id } => {
                server.at(
                    item_path(&col_id, &item_id),
                    IFACE_ITEM,
                    SecretItemHandler { col_id, item_id },
                );
            }
            SecretServerOp::RemoveItem { col_id, item_id } => {
                server.remove(&item_path(&col_id, &item_id), IFACE_ITEM);
            }
        }
    }
}

fn collection_path(col_id: &str) -> String {
    format!("{COLLECTION_PREFIX}{col_id}")
}

fn alias_path(alias: &str) -> String {
    format!("{ALIAS_PREFIX}{alias}")
}

fn item_path(col_id: &str, item_id: &str) -> String {
    format!("{COLLECTION_PREFIX}{col_id}/{item_id}")
}

fn session_path(id: u64) -> String {
    format!("{SESSION_PREFIX}s{id}")
}

fn is_valid_dbus_segment(seg: &str) -> bool {
    !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn object_path_array(paths: Vec<String>) -> Value {
    Value::Array {
        elem_sig: "o".to_string(),
        items: paths.into_iter().map(Value::ObjectPath).collect(),
    }
}

fn byte_array(bytes: Vec<u8>) -> Value {
    Value::Array {
        elem_sig: "y".to_string(),
        items: bytes.into_iter().map(Value::Byte).collect(),
    }
}

fn dict_ss(attrs: &BTreeMap<String, String>) -> Value {
    Value::Array {
        elem_sig: "{ss}".to_string(),
        items: attrs
            .iter()
            .map(|(k, v)| {
                Value::DictEntry(
                    Box::new(Value::String(k.clone())),
                    Box::new(Value::String(v.clone())),
                )
            })
            .collect(),
    }
}

fn secret_struct(
    session_path: &str,
    params: Vec<u8>,
    value: Vec<u8>,
    content_type: String,
) -> Value {
    Value::Struct(vec![
        Value::ObjectPath(session_path.to_string()),
        byte_array(params),
        byte_array(value),
        Value::String(content_type),
    ])
}

fn invalid_args(message: impl Into<String>) -> CallOutcome {
    CallOutcome::Error {
        name: ERR_INVALID_ARGS.to_string(),
        message: message.into(),
    }
}

fn failed(message: impl Into<String>) -> CallOutcome {
    CallOutcome::Error {
        name: ERR_FAILED.to_string(),
        message: message.into(),
    }
}

fn no_session(session: &str) -> CallOutcome {
    CallOutcome::Error {
        name: ERR_NO_SESSION.to_string(),
        message: format!("session does not exist: {session}"),
    }
}

fn no_such_object(path: &str) -> CallOutcome {
    CallOutcome::Error {
        name: ERR_NO_SUCH_OBJECT.to_string(),
        message: format!("object does not exist: {path}"),
    }
}

fn parse_byte_array(val: &Value) -> Result<Vec<u8>, String> {
    let Value::Array { elem_sig, items } = val else {
        return Err("expected byte array (ay)".to_string());
    };
    if elem_sig != "y" {
        return Err(format!("expected byte array (ay), got a{elem_sig}"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::Byte(b) = item else {
            return Err("expected byte element in ay".to_string());
        };
        out.push(*b);
    }
    Ok(out)
}

fn parse_object_path_array(val: &Value) -> Result<Vec<String>, String> {
    let Value::Array { elem_sig, items } = val else {
        return Err("expected object path array (ao)".to_string());
    };
    if elem_sig != "o" {
        return Err(format!("expected object path array (ao), got a{elem_sig}"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::ObjectPath(p) = item else {
            return Err("expected object path element in ao".to_string());
        };
        out.push(p.clone());
    }
    Ok(out)
}

fn parse_string_dict(val: &Value) -> Result<BTreeMap<String, String>, String> {
    let Value::Array { elem_sig, items } = val else {
        return Err("expected string dictionary (a{ss})".to_string());
    };
    if elem_sig != "{ss}" {
        return Err(format!("expected string dictionary (a{{ss}}), got a{elem_sig}"));
    }
    let mut out = BTreeMap::new();
    for item in items {
        let Value::DictEntry(k, v) = item else {
            return Err("expected dict entry in a{ss}".to_string());
        };
        let (Value::String(key), Value::String(value)) = (k.as_ref(), v.as_ref()) else {
            return Err("expected (s, s) dict entry in a{ss}".to_string());
        };
        out.insert(key.clone(), value.clone());
    }
    Ok(out)
}

fn parse_sv_dict(val: &Value) -> Result<Vec<(&str, &Value)>, String> {
    let Value::Array { elem_sig, items } = val else {
        return Err("expected property dictionary (a{sv})".to_string());
    };
    if elem_sig != "{sv}" {
        return Err(format!("expected property dictionary (a{{sv}}), got a{elem_sig}"));
    }
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let Value::DictEntry(k, v) = item else {
            return Err("expected dict entry in a{sv}".to_string());
        };
        let (Value::String(key), Value::Variant(inner)) = (k.as_ref(), v.as_ref()) else {
            return Err("expected (s, v) dict entry in a{sv}".to_string());
        };
        entries.push((key.as_str(), inner.as_ref()));
    }
    Ok(entries)
}

fn parse_secret_struct(val: &Value) -> Result<(String, Vec<u8>, Vec<u8>, String), String> {
    let Value::Struct(fields) = val else {
        return Err("expected secret struct (oayays)".to_string());
    };
    let [
        Value::ObjectPath(session),
        params_val,
        value_val,
        Value::String(content_type),
    ] = fields.as_slice()
    else {
        return Err("secret struct must have signature (oayays)".to_string());
    };
    let params = parse_byte_array(params_val)?;
    let value = parse_byte_array(value_val)?;
    Ok((session.clone(), params, value, content_type.clone()))
}

fn resolve_item_path<'a>(store: &'a SecretStore, path: &'a str) -> Option<(&'a str, &'a str)> {
    if let Some(rest) = path.strip_prefix(COLLECTION_PREFIX) {
        let (col_id, item_id) = rest.split_once('/')?;
        if col_id.is_empty() || item_id.is_empty() || item_id.contains('/') {
            return None;
        }
        return store.item(col_id, item_id).map(|_| (col_id, item_id));
    }
    if let Some(rest) = path.strip_prefix(ALIAS_PREFIX) {
        let (alias, item_id) = rest.split_once('/')?;
        if alias.is_empty() || item_id.is_empty() || item_id.contains('/') {
            return None;
        }
        let col_id = store.resolve_alias(alias)?;
        return store.item(col_id, item_id).map(|_| (col_id, item_id));
    }
    None
}

fn secrets_runtime_mut(state: &mut PortalState) -> Result<&mut SecretsRuntime, CallOutcome> {
    state
        .secrets
        .as_mut()
        .ok_or_else(|| failed("secret service runtime not initialized"))
}

struct SecretServiceHandler;

impl InterfaceHandler<PortalState> for SecretServiceHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        let rt = match secrets_runtime_mut(state) {
            Ok(rt) => rt,
            Err(err) => return err,
        };

        match member {
            "OpenSession" => {
                let [Value::String(algorithm), Value::Variant(inner)] = args.as_slice() else {
                    return invalid_args("OpenSession expects (s algorithm, v input)");
                };

                let (cipher, output) = match algorithm.as_str() {
                    "plain" => (
                        SessionCipher::open_plain(),
                        Value::Variant(Box::new(Value::String(String::new()))),
                    ),
                    "dh-ietf1024-sha256-aes128-cbc-pkcs7" => {
                        let client_pub = match parse_byte_array(inner.as_ref()) {
                            Ok(bytes) => bytes,
                            Err(msg) => {
                                return invalid_args(format!(
                                    "OpenSession dh input must be byte array (ay): {msg}"
                                ));
                            }
                        };
                        match SessionCipher::open_dh_ietf1024(&client_pub) {
                            Ok((cipher, server_pub)) => {
                                (cipher, Value::Variant(Box::new(byte_array(server_pub))))
                            }
                            Err(msg) => return invalid_args(msg),
                        }
                    }
                    other => {
                        return CallOutcome::Error {
                            name: ERR_NOT_SUPPORTED.to_string(),
                            message: format!("unsupported session algorithm: {other}"),
                        };
                    }
                };

                let path = session_path(rt.next_session_id);
                rt.next_session_id += 1;
                rt.sessions.insert(path.clone(), cipher);
                rt.pending_ops.push(SecretServerOp::ExportSession(path.clone()));

                CallOutcome::Reply(vec![output, Value::ObjectPath(path)])
            }
            "CreateCollection" => {
                let [props_val, Value::String(alias)] = args.as_slice() else {
                    return invalid_args("CreateCollection expects (a{sv} properties, s alias)");
                };
                if !alias.is_empty() && !is_valid_dbus_segment(alias) {
                    return invalid_args(format!("invalid collection alias '{alias}'"));
                }
                let props = match parse_sv_dict(props_val) {
                    Ok(p) => p,
                    Err(msg) => return invalid_args(msg),
                };

                let mut label = String::new();
                for (key, val) in props {
                    if key == "org.freedesktop.Secret.Collection.Label" {
                        let Value::String(s) = val else {
                            return invalid_args(
                                "org.freedesktop.Secret.Collection.Label must be string",
                            );
                        };
                        label = s.clone();
                    }
                }

                let (col_id, created) = match rt.store.create_collection(&label, alias) {
                    Ok(res) => res,
                    Err(err) => return failed(format!("create collection failed: {err}")),
                };
                let col_path = collection_path(&col_id);

                if created {
                    rt.pending_ops
                        .push(SecretServerOp::ExportCollection(col_id.clone()));
                    if !alias.is_empty() {
                        rt.pending_ops
                            .push(SecretServerOp::ExportAlias(alias.clone()));
                    }
                    ctx.signal_emitter().emit(
                        ctx.dispatcher(),
                        SECRETS_SERVICE_PATH,
                        IFACE_SERVICE,
                        "CollectionCreated",
                        vec![Value::ObjectPath(col_path.clone())],
                    );
                }

                CallOutcome::Reply(vec![
                    Value::ObjectPath(col_path),
                    Value::ObjectPath("/".to_string()),
                ])
            }
            "SearchItems" => {
                let [attrs_val] = args.as_slice() else {
                    return invalid_args("SearchItems expects (a{ss} attributes)");
                };
                let attrs = match parse_string_dict(attrs_val) {
                    Ok(a) => a,
                    Err(msg) => return invalid_args(msg),
                };
                let paths = rt
                    .store
                    .search_items(None, &attrs)
                    .into_iter()
                    .map(|(col_id, item_id)| item_path(&col_id, &item_id))
                    .collect();
                CallOutcome::Reply(vec![
                    object_path_array(paths),
                    object_path_array(Vec::new()),
                ])
            }
            "Unlock" => {
                let [objects_val] = args.as_slice() else {
                    return invalid_args("Unlock expects (ao objects)");
                };
                let objects = match parse_object_path_array(objects_val) {
                    Ok(objs) => objs,
                    Err(msg) => return invalid_args(msg),
                };
                CallOutcome::Reply(vec![
                    object_path_array(objects),
                    Value::ObjectPath("/".to_string()),
                ])
            }
            "Lock" => {
                let [objects_val] = args.as_slice() else {
                    return invalid_args("Lock expects (ao objects)");
                };
                if let Err(msg) = parse_object_path_array(objects_val) {
                    return invalid_args(msg);
                }
                CallOutcome::Reply(vec![
                    object_path_array(Vec::new()),
                    Value::ObjectPath("/".to_string()),
                ])
            }
            "GetSecrets" => {
                let [items_val, Value::ObjectPath(session)] = args.as_slice() else {
                    return invalid_args("GetSecrets expects (ao items, o session)");
                };
                let item_paths = match parse_object_path_array(items_val) {
                    Ok(paths) => paths,
                    Err(msg) => return invalid_args(msg),
                };
                let Some(cipher) = rt.sessions.get(session) else {
                    return no_session(session);
                };

                let mut entries = Vec::new();
                for path in item_paths {
                    let Some((col_id, item_id)) = resolve_item_path(&rt.store, &path) else {
                        continue;
                    };
                    let Some(item) = rt.store.item(col_id, item_id) else {
                        continue;
                    };
                    let (params, ct) = match cipher.encrypt(&item.secret) {
                        Ok(res) => res,
                        Err(msg) => return failed(format!("encrypt secret failed: {msg}")),
                    };
                    let sec = secret_struct(session, params, ct, item.content_type.clone());
                    entries.push(Value::DictEntry(
                        Box::new(Value::ObjectPath(path)),
                        Box::new(sec),
                    ));
                }

                CallOutcome::Reply(vec![Value::Array {
                    elem_sig: "{o(oayays)}".to_string(),
                    items: entries,
                }])
            }
            "ReadAlias" => {
                let [Value::String(name)] = args.as_slice() else {
                    return invalid_args("ReadAlias expects (s name)");
                };
                let path = match rt.store.resolve_alias(name) {
                    Some(col_id) => collection_path(col_id),
                    None => "/".to_string(),
                };
                CallOutcome::Reply(vec![Value::ObjectPath(path)])
            }
            "SetAlias" => {
                let [Value::String(name), Value::ObjectPath(collection)] = args.as_slice() else {
                    return invalid_args("SetAlias expects (s name, o collection)");
                };
                if !is_valid_dbus_segment(name) {
                    return invalid_args(format!("invalid alias name '{name}'"));
                }
                if collection == "/" {
                    if let Err(err) = rt.store.set_alias(name, None) {
                        return failed(format!("remove alias failed: {err}"));
                    }
                    rt.pending_ops.push(SecretServerOp::RemoveAlias(name.clone()));
                    return CallOutcome::Reply(Vec::new());
                }

                let Some(col_id) = collection
                    .strip_prefix(COLLECTION_PREFIX)
                    .filter(|id| !id.is_empty() && !id.contains('/'))
                else {
                    return no_such_object(collection);
                };
                if rt.store.collection(col_id).is_none() {
                    return no_such_object(collection);
                }
                if let Err(err) = rt.store.set_alias(name, Some(col_id)) {
                    return failed(format!("set alias failed: {err}"));
                }
                rt.pending_ops.push(SecretServerOp::ExportAlias(name.clone()));
                CallOutcome::Reply(Vec::new())
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        let rt = state
            .secrets
            .as_ref()
            .ok_or(PropertyError::UnknownProperty)?;
        match name {
            "Collections" => Ok(collections_property_value(rt)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn set_property(
        &mut self,
        _state: &mut PortalState,
        name: &str,
        _value: Value,
    ) -> Result<(), PropertyError> {
        match name {
            "Collections" => Err(PropertyError::ReadOnly),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, state: &PortalState) -> BTreeMap<String, Value> {
        let Some(rt) = state.secrets.as_ref() else {
            return BTreeMap::new();
        };
        BTreeMap::from([("Collections".to_string(), collections_property_value(rt))])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"OpenSession\">\n\
                   <arg name=\"algorithm\" type=\"s\" direction=\"in\"/>\n\
                   <arg name=\"input\" type=\"v\" direction=\"in\"/>\n\
                   <arg name=\"output\" type=\"v\" direction=\"out\"/>\n\
                   <arg name=\"result\" type=\"o\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"CreateCollection\">\n\
                   <arg name=\"properties\" type=\"a{sv}\" direction=\"in\"/>\n\
                   <arg name=\"alias\" type=\"s\" direction=\"in\"/>\n\
                   <arg name=\"collection\" type=\"o\" direction=\"out\"/>\n\
                   <arg name=\"prompt\" type=\"o\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"SearchItems\">\n\
                   <arg name=\"attributes\" type=\"a{ss}\" direction=\"in\"/>\n\
                   <arg name=\"unlocked\" type=\"ao\" direction=\"out\"/>\n\
                   <arg name=\"locked\" type=\"ao\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"Unlock\">\n\
                   <arg name=\"objects\" type=\"ao\" direction=\"in\"/>\n\
                   <arg name=\"unlocked\" type=\"ao\" direction=\"out\"/>\n\
                   <arg name=\"prompt\" type=\"o\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"Lock\">\n\
                   <arg name=\"objects\" type=\"ao\" direction=\"in\"/>\n\
                   <arg name=\"locked\" type=\"ao\" direction=\"out\"/>\n\
                   <arg name=\"prompt\" type=\"o\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"GetSecrets\">\n\
                   <arg name=\"items\" type=\"ao\" direction=\"in\"/>\n\
                   <arg name=\"session\" type=\"o\" direction=\"in\"/>\n\
                   <arg name=\"secrets\" type=\"a{o(oayays)}\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"ReadAlias\">\n\
                   <arg name=\"name\" type=\"s\" direction=\"in\"/>\n\
                   <arg name=\"collection\" type=\"o\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"SetAlias\">\n\
                   <arg name=\"name\" type=\"s\" direction=\"in\"/>\n\
                   <arg name=\"collection\" type=\"o\" direction=\"in\"/>\n\
                 </method>\n\
                 <signal name=\"CollectionCreated\">\n\
                   <arg name=\"collection\" type=\"o\"/>\n\
                 </signal>\n\
                 <signal name=\"CollectionDeleted\">\n\
                   <arg name=\"collection\" type=\"o\"/>\n\
                 </signal>\n\
                 <signal name=\"CollectionChanged\">\n\
                   <arg name=\"collection\" type=\"o\"/>\n\
                 </signal>\n\
                 <property name=\"Collections\" type=\"ao\" access=\"read\"/>",
        )
    }
}

fn collections_property_value(rt: &SecretsRuntime) -> Value {
    let paths = rt
        .store
        .collection_ids()
        .into_iter()
        .map(|id| collection_path(&id))
        .collect();
    object_path_array(paths)
}

struct SecretSessionHandler;

impl InterfaceHandler<PortalState> for SecretSessionHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "Close" => {
                if !args.is_empty() {
                    return invalid_args("Close expects no arguments");
                }
                if let Some(rt) = state.secrets.as_mut() {
                    rt.sessions.remove(ctx.path());
                }
                ctx.unexport_self();
                CallOutcome::Reply(Vec::new())
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some("    <method name=\"Close\"/>")
    }
}

enum CollectionTarget {
    ById(String),
    ByAlias(String),
}

struct SecretCollectionHandler {
    target: CollectionTarget,
}

impl SecretCollectionHandler {
    fn resolve_col_id<'a>(&self, store: &'a SecretStore) -> Option<&'a str> {
        match &self.target {
            CollectionTarget::ById(id) => store.collection(id).map(|c| c.id.as_str()),
            CollectionTarget::ByAlias(alias) => store.resolve_alias(alias),
        }
    }
}

impl InterfaceHandler<PortalState> for SecretCollectionHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        let req_path = ctx.path().to_string();
        let rt = match secrets_runtime_mut(state) {
            Ok(rt) => rt,
            Err(err) => return err,
        };

        match member {
            "Delete" => {
                if !args.is_empty() {
                    return invalid_args("Delete expects no arguments");
                }
                let Some(col_id) = self.resolve_col_id(&rt.store).map(str::to_string) else {
                    return no_such_object(&req_path);
                };

                let item_ids: Vec<String> = rt
                    .store
                    .collection(&col_id)
                    .map(|c| c.items.keys().cloned().collect())
                    .unwrap_or_default();
                let aliases: Vec<String> = rt
                    .store
                    .aliases()
                    .iter()
                    .filter_map(|(alias, cid)| (cid == &col_id).then(|| alias.clone()))
                    .collect();

                match rt.store.delete_collection(&col_id) {
                    Ok(true) => {}
                    Ok(false) => return no_such_object(&req_path),
                    Err(err) => return failed(format!("delete collection failed: {err}")),
                }

                for item_id in item_ids {
                    rt.pending_ops.push(SecretServerOp::RemoveItem {
                        col_id: col_id.clone(),
                        item_id,
                    });
                }
                for alias in aliases {
                    rt.pending_ops.push(SecretServerOp::RemoveAlias(alias));
                }
                rt.pending_ops
                    .push(SecretServerOp::RemoveCollection(col_id.clone()));

                ctx.signal_emitter().emit(
                    ctx.dispatcher(),
                    SECRETS_SERVICE_PATH,
                    IFACE_SERVICE,
                    "CollectionDeleted",
                    vec![Value::ObjectPath(collection_path(&col_id))],
                );

                CallOutcome::Reply(vec![Value::ObjectPath("/".to_string())])
            }
            "SearchItems" => {
                let [attrs_val] = args.as_slice() else {
                    return invalid_args("SearchItems expects (a{ss} attributes)");
                };
                let attrs = match parse_string_dict(attrs_val) {
                    Ok(a) => a,
                    Err(msg) => return invalid_args(msg),
                };
                let Some(col_id) = self.resolve_col_id(&rt.store) else {
                    return no_such_object(&req_path);
                };
                let paths = rt
                    .store
                    .search_items(Some(col_id), &attrs)
                    .into_iter()
                    .map(|(cid, item_id)| item_path(&cid, &item_id))
                    .collect();
                CallOutcome::Reply(vec![object_path_array(paths)])
            }
            "CreateItem" => {
                let [props_val, secret_val, Value::Boolean(replace)] = args.as_slice() else {
                    return invalid_args(
                        "CreateItem expects (a{sv} properties, (oayays) secret, b replace)",
                    );
                };
                let props = match parse_sv_dict(props_val) {
                    Ok(p) => p,
                    Err(msg) => return invalid_args(msg),
                };
                let mut label = String::new();
                let mut attrs = BTreeMap::new();
                for (key, val) in props {
                    match key {
                        "org.freedesktop.Secret.Item.Label" => {
                            let Value::String(s) = val else {
                                return invalid_args(
                                    "org.freedesktop.Secret.Item.Label must be string",
                                );
                            };
                            label = s.clone();
                        }
                        "org.freedesktop.Secret.Item.Attributes" => {
                            attrs = match parse_string_dict(val) {
                                Ok(a) => a,
                                Err(msg) => return invalid_args(msg),
                            };
                        }
                        _ => {}
                    }
                }

                let (session_path, params, ciphertext, content_type) =
                    match parse_secret_struct(secret_val) {
                        Ok(parts) => parts,
                        Err(msg) => return invalid_args(msg),
                    };

                let Some(col_id) = self.resolve_col_id(&rt.store).map(str::to_string) else {
                    return no_such_object(&req_path);
                };
                let Some(cipher) = rt.sessions.get(&session_path) else {
                    return no_session(&session_path);
                };
                let plaintext = match cipher.decrypt(&params, &ciphertext) {
                    Ok(pt) => pt,
                    Err(msg) => return invalid_args(msg),
                };

                let created_res = match rt.store.create_item(
                    &col_id,
                    label,
                    attrs,
                    plaintext,
                    content_type,
                    *replace,
                ) {
                    Ok(Some(res)) => res,
                    Ok(None) => return no_such_object(&req_path),
                    Err(err) => return failed(format!("create item failed: {err}")),
                };

                let (item_id, created) = created_res;
                let canonical_col_path = collection_path(&col_id);
                let canonical_item_path = item_path(&col_id, &item_id);

                if created {
                    rt.pending_ops.push(SecretServerOp::ExportItem {
                        col_id: col_id.clone(),
                        item_id,
                    });
                    ctx.signal_emitter().emit(
                        ctx.dispatcher(),
                        canonical_col_path,
                        IFACE_COLLECTION,
                        "ItemCreated",
                        vec![Value::ObjectPath(canonical_item_path.clone())],
                    );
                } else {
                    ctx.signal_emitter().emit(
                        ctx.dispatcher(),
                        canonical_col_path,
                        IFACE_COLLECTION,
                        "ItemChanged",
                        vec![Value::ObjectPath(canonical_item_path.clone())],
                    );
                }

                CallOutcome::Reply(vec![
                    Value::ObjectPath(canonical_item_path),
                    Value::ObjectPath("/".to_string()),
                ])
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        let rt = state
            .secrets
            .as_ref()
            .ok_or(PropertyError::UnknownProperty)?;
        let Some(col_id) = self.resolve_col_id(&rt.store) else {
            return Err(PropertyError::Custom {
                name: ERR_NO_SUCH_OBJECT.to_string(),
                message: "collection does not exist".to_string(),
            });
        };
        let col = rt.store.collection(col_id).ok_or(PropertyError::Custom {
            name: ERR_NO_SUCH_OBJECT.to_string(),
            message: "collection does not exist".to_string(),
        })?;

        match name {
            "Items" => {
                let paths = col
                    .items
                    .keys()
                    .map(|item_id| item_path(&col.id, item_id))
                    .collect();
                Ok(object_path_array(paths))
            }
            "Label" => Ok(Value::String(col.label.clone())),
            "Locked" => Ok(Value::Boolean(false)),
            "Created" => Ok(Value::Uint64(col.created)),
            "Modified" => Ok(Value::Uint64(col.modified)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn set_property(
        &mut self,
        state: &mut PortalState,
        name: &str,
        value: Value,
    ) -> Result<(), PropertyError> {
        match name {
            "Label" => {
                let Value::String(label) = value else {
                    return Err(PropertyError::InvalidArgs("Label must be string".to_string()));
                };
                let rt = state
                    .secrets
                    .as_mut()
                    .ok_or(PropertyError::UnknownProperty)?;
                let Some(col_id) = self.resolve_col_id(&rt.store).map(str::to_string) else {
                    return Err(PropertyError::Custom {
                        name: ERR_NO_SUCH_OBJECT.to_string(),
                        message: "collection does not exist".to_string(),
                    });
                };
                match rt.store.set_collection_label(&col_id, label) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(PropertyError::Custom {
                        name: ERR_NO_SUCH_OBJECT.to_string(),
                        message: "collection does not exist".to_string(),
                    }),
                    Err(err) => Err(PropertyError::Custom {
                        name: ERR_FAILED.to_string(),
                        message: format!("set collection label failed: {err}"),
                    }),
                }
            }
            "Items" | "Locked" | "Created" | "Modified" => Err(PropertyError::ReadOnly),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, state: &PortalState) -> BTreeMap<String, Value> {
        let Some(rt) = state.secrets.as_ref() else {
            return BTreeMap::new();
        };
        let Some(col_id) = self.resolve_col_id(&rt.store) else {
            return BTreeMap::new();
        };
        let Some(col) = rt.store.collection(col_id) else {
            return BTreeMap::new();
        };
        let items = col
            .items
            .keys()
            .map(|item_id| item_path(&col.id, item_id))
            .collect();

        BTreeMap::from([
            ("Items".to_string(), object_path_array(items)),
            ("Label".to_string(), Value::String(col.label.clone())),
            ("Locked".to_string(), Value::Boolean(false)),
            ("Created".to_string(), Value::Uint64(col.created)),
            ("Modified".to_string(), Value::Uint64(col.modified)),
        ])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"Delete\">\n\
                   <arg name=\"prompt\" type=\"o\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"SearchItems\">\n\
                   <arg name=\"attributes\" type=\"a{ss}\" direction=\"in\"/>\n\
                   <arg name=\"results\" type=\"ao\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"CreateItem\">\n\
                   <arg name=\"properties\" type=\"a{sv}\" direction=\"in\"/>\n\
                   <arg name=\"secret\" type=\"(oayays)\" direction=\"in\"/>\n\
                   <arg name=\"replace\" type=\"b\" direction=\"in\"/>\n\
                   <arg name=\"item\" type=\"o\" direction=\"out\"/>\n\
                   <arg name=\"prompt\" type=\"o\" direction=\"out\"/>\n\
                 </method>\n\
                 <signal name=\"ItemCreated\">\n\
                   <arg name=\"item\" type=\"o\"/>\n\
                 </signal>\n\
                 <signal name=\"ItemDeleted\">\n\
                   <arg name=\"item\" type=\"o\"/>\n\
                 </signal>\n\
                 <signal name=\"ItemChanged\">\n\
                   <arg name=\"item\" type=\"o\"/>\n\
                 </signal>\n\
                 <property name=\"Items\" type=\"ao\" access=\"read\"/>\n\
                 <property name=\"Label\" type=\"s\" access=\"readwrite\"/>\n\
                 <property name=\"Locked\" type=\"b\" access=\"read\"/>\n\
                 <property name=\"Created\" type=\"t\" access=\"read\"/>\n\
                 <property name=\"Modified\" type=\"t\" access=\"read\"/>",
        )
    }
}

struct SecretItemHandler {
    col_id: String,
    item_id: String,
}

impl InterfaceHandler<PortalState> for SecretItemHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        let req_path = ctx.path().to_string();
        let rt = match secrets_runtime_mut(state) {
            Ok(rt) => rt,
            Err(err) => return err,
        };

        match member {
            "Delete" => {
                if !args.is_empty() {
                    return invalid_args("Delete expects no arguments");
                }
                match rt.store.delete_item(&self.col_id, &self.item_id) {
                    Ok(true) => {}
                    Ok(false) => return no_such_object(&req_path),
                    Err(err) => return failed(format!("delete item failed: {err}")),
                }
                ctx.unexport_self();
                ctx.signal_emitter().emit(
                    ctx.dispatcher(),
                    collection_path(&self.col_id),
                    IFACE_COLLECTION,
                    "ItemDeleted",
                    vec![Value::ObjectPath(item_path(&self.col_id, &self.item_id))],
                );
                CallOutcome::Reply(vec![Value::ObjectPath("/".to_string())])
            }
            "GetSecret" => {
                let [Value::ObjectPath(session)] = args.as_slice() else {
                    return invalid_args("GetSecret expects (o session)");
                };
                let Some(cipher) = rt.sessions.get(session) else {
                    return no_session(session);
                };
                let Some(item) = rt.store.item(&self.col_id, &self.item_id) else {
                    return no_such_object(&req_path);
                };
                let (params, ct) = match cipher.encrypt(&item.secret) {
                    Ok(res) => res,
                    Err(msg) => return failed(format!("encrypt secret failed: {msg}")),
                };
                CallOutcome::Reply(vec![secret_struct(
                    session,
                    params,
                    ct,
                    item.content_type.clone(),
                )])
            }
            "SetSecret" => {
                let [secret_val] = args.as_slice() else {
                    return invalid_args("SetSecret expects ((oayays) secret)");
                };
                let (session_path, params, ciphertext, content_type) =
                    match parse_secret_struct(secret_val) {
                        Ok(parts) => parts,
                        Err(msg) => return invalid_args(msg),
                    };
                let Some(cipher) = rt.sessions.get(&session_path) else {
                    return no_session(&session_path);
                };
                let plaintext = match cipher.decrypt(&params, &ciphertext) {
                    Ok(pt) => pt,
                    Err(msg) => return invalid_args(msg),
                };
                match rt
                    .store
                    .set_item_secret(&self.col_id, &self.item_id, plaintext, content_type)
                {
                    Ok(true) => {}
                    Ok(false) => return no_such_object(&req_path),
                    Err(err) => return failed(format!("set item secret failed: {err}")),
                }
                ctx.signal_emitter().emit(
                    ctx.dispatcher(),
                    collection_path(&self.col_id),
                    IFACE_COLLECTION,
                    "ItemChanged",
                    vec![Value::ObjectPath(item_path(&self.col_id, &self.item_id))],
                );
                CallOutcome::Reply(Vec::new())
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        let rt = state
            .secrets
            .as_ref()
            .ok_or(PropertyError::UnknownProperty)?;
        let item = rt
            .store
            .item(&self.col_id, &self.item_id)
            .ok_or(PropertyError::Custom {
                name: ERR_NO_SUCH_OBJECT.to_string(),
                message: "item does not exist".to_string(),
            })?;

        match name {
            "Locked" => Ok(Value::Boolean(false)),
            "Attributes" => Ok(dict_ss(&item.attributes)),
            "Label" => Ok(Value::String(item.label.clone())),
            "Created" => Ok(Value::Uint64(item.created)),
            "Modified" => Ok(Value::Uint64(item.modified)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn set_property(
        &mut self,
        state: &mut PortalState,
        name: &str,
        value: Value,
    ) -> Result<(), PropertyError> {
        match name {
            "Attributes" => {
                let attrs = parse_string_dict(&value).map_err(PropertyError::InvalidArgs)?;
                let rt = state
                    .secrets
                    .as_mut()
                    .ok_or(PropertyError::UnknownProperty)?;
                match rt
                    .store
                    .set_item_attributes(&self.col_id, &self.item_id, attrs)
                {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(PropertyError::Custom {
                        name: ERR_NO_SUCH_OBJECT.to_string(),
                        message: "item does not exist".to_string(),
                    }),
                    Err(err) => Err(PropertyError::Custom {
                        name: ERR_FAILED.to_string(),
                        message: format!("set item attributes failed: {err}"),
                    }),
                }
            }
            "Label" => {
                let Value::String(label) = value else {
                    return Err(PropertyError::InvalidArgs("Label must be string".to_string()));
                };
                let rt = state
                    .secrets
                    .as_mut()
                    .ok_or(PropertyError::UnknownProperty)?;
                match rt.store.set_item_label(&self.col_id, &self.item_id, label) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(PropertyError::Custom {
                        name: ERR_NO_SUCH_OBJECT.to_string(),
                        message: "item does not exist".to_string(),
                    }),
                    Err(err) => Err(PropertyError::Custom {
                        name: ERR_FAILED.to_string(),
                        message: format!("set item label failed: {err}"),
                    }),
                }
            }
            "Locked" | "Created" | "Modified" => Err(PropertyError::ReadOnly),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, state: &PortalState) -> BTreeMap<String, Value> {
        let Some(rt) = state.secrets.as_ref() else {
            return BTreeMap::new();
        };
        let Some(item) = rt.store.item(&self.col_id, &self.item_id) else {
            return BTreeMap::new();
        };
        BTreeMap::from([
            ("Locked".to_string(), Value::Boolean(false)),
            ("Attributes".to_string(), dict_ss(&item.attributes)),
            ("Label".to_string(), Value::String(item.label.clone())),
            ("Created".to_string(), Value::Uint64(item.created)),
            ("Modified".to_string(), Value::Uint64(item.modified)),
        ])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"Delete\">\n\
                   <arg name=\"prompt\" type=\"o\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"GetSecret\">\n\
                   <arg name=\"session\" type=\"o\" direction=\"in\"/>\n\
                   <arg name=\"secret\" type=\"(oayays)\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"SetSecret\">\n\
                   <arg name=\"secret\" type=\"(oayays)\" direction=\"in\"/>\n\
                 </method>\n\
                 <property name=\"Locked\" type=\"b\" access=\"read\"/>\n\
                 <property name=\"Attributes\" type=\"a{ss}\" access=\"readwrite\"/>\n\
                 <property name=\"Label\" type=\"s\" access=\"readwrite\"/>\n\
                 <property name=\"Created\" type=\"t\" access=\"read\"/>\n\
                 <property name=\"Modified\" type=\"t\" access=\"read\"/>",
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use aes::Aes128;
    use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
    use hkdf::Hkdf;
    use microbox_portal::secrets_crypto::IETF1024_PRIME_HEX;
    use num_bigint::BigUint;
    use sha2::Sha256;
    use tema_dbus::bridge::command_bridge;
    use tema_dbus::connection::{DbusAction, DbusCallbacks, DbusConnection, DbusConnectionId};
    use tema_dbus::handshake::HandshakeResult;
    use tema_dbus::server::{ERR_PROPERTY_READ_ONLY, ERR_UNKNOWN_OBJECT, PROPERTIES_INTERFACE};
    use tema_dbus::wire::{Message, MessageType};
    use tema_dbus::{DbusError, ReceivedMessage};
    use tema_runner::io_uring::model::IoUringState;
    use tema_runner::{
        Dispatcher, Model, ModelAction, ModelFailure, Redispatcher, Runner, ShutdownReason,
    };

    use super::*;
    use crate::{PortalAppAction, PortalAppModel, PortalCommand, SettingsStore};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(name: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "microbox_portal_secrets_dbus_test_{name}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    enum TestAction {
        MethodCall(ReceivedMessage),
        Disconnected(DbusError),
    }

    impl ModelAction for TestAction {}

    struct TestAppModel {
        server: ObjectServer<PortalState>,
    }

    impl Model for TestAppModel {
        type State = PortalState;
        type Action = TestAction;

        fn process(
            &mut self,
            state: &mut PortalState,
            action: TestAction,
            dispatcher: &mut Dispatcher<PortalState>,
        ) -> Result<(), ModelFailure> {
            match action {
                TestAction::MethodCall(received) => {
                    self.server.dispatch_method_call(state, received, dispatcher);
                    flush_secret_ops(&mut self.server, state);
                }
                TestAction::Disconnected(err) => {
                    let _ = err;
                    return Err(ModelFailure::Shutdown(ShutdownReason::Quit));
                }
            }
            Ok(())
        }
    }

    struct TestHarness {
        peer: Option<UnixStream>,
        read_buf: Vec<u8>,
        next_serial: u32,
        runner_thread: Option<JoinHandle<()>>,
        _dir: TempDirGuard,
    }

    impl TestHarness {
        fn new(name: &str) -> Self {
            let dir = TempDirGuard::new(name);
            let store = SecretStore::load_or_init(&dir.0).expect("load_or_init");
            let rt = SecretsRuntime::new(store);

            let (peer_sock, server_sock) = UnixStream::pair().expect("unix stream pair");
            peer_sock
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set read timeout");

            let (ready_tx, ready_rx) = std::sync::mpsc::channel();

            let runner_thread = std::thread::spawn(move || {
                let conn_id = DbusConnectionId::new(1);
                let mut server = ObjectServer::new(conn_id);
                export_initial_secret_objects(&mut server, &rt);

                let (cmd_tx, _bridge) = command_bridge::<PortalState, PortalCommand>(
                    Redispatcher::to::<PortalAppModel>(PortalAppAction::WorkerCommand),
                )
                .expect("command bridge");

                let state = PortalState {
                    pending_replies: BTreeMap::new(),
                    next_seq: 1,
                    cmd_tx,
                    portal_sock: PathBuf::from("/tmp/portal.sock"),
                    settings: SettingsStore::from_theme(None),
                    portal_notifications: BTreeMap::new(),
                    secrets: Some(rt),
                    tray: crate::tray_guest::GuestTrayState::new_inert(),
                    pw_portal: crate::pw_portal_guest::GuestPwPortalState::new(None),
                };

                let callbacks = DbusCallbacks {
                    on_signal: Redispatcher::None,
                    on_method_call: Redispatcher::to::<TestAppModel>(TestAction::MethodCall),
                    on_disconnect: Redispatcher::to::<TestAppModel>(TestAction::Disconnected),
                };
                let hs = HandshakeResult {
                    stream: server_sock,
                    unique_name: ":1.99".to_string(),
                    unix_fds_supported: false,
                    buffered_bytes: Vec::new(),
                    buffered_fds: VecDeque::new(),
                };
                let dbus_conn =
                    DbusConnection::from_handshake(conn_id, hs, callbacks).expect("from_handshake");
                let ring = IoUringState::try_new().expect("create io_uring");

                let mut runner = Runner::with_state(state);
                runner.add_model(Box::new(ring));
                runner.add_model(Box::new(TestAppModel { server }));
                runner.add_instance(conn_id, dbus_conn);

                let mut dispatcher = Dispatcher::default();
                dispatcher.dispatch_to(conn_id, DbusAction::Start);
                let _ = ready_tx.send(());
                let _ = runner.run(dispatcher);
            });

            ready_rx.recv().expect("runner started");

            Self {
                peer: Some(peer_sock),
                read_buf: Vec::new(),
                next_serial: 1,
                runner_thread: Some(runner_thread),
                _dir: dir,
            }
        }

        fn read_next_message(&mut self) -> Message {
            let peer = self.peer.as_mut().expect("peer open");
            let mut chunk = [0u8; 4096];
            loop {
                if let Some(frame_len) =
                    Message::peek_frame_len(&self.read_buf).expect("valid dbus frame header")
                    && self.read_buf.len() >= frame_len
                {
                    let (msg, consumed) =
                        Message::decode(&self.read_buf).expect("decode dbus frame");
                    self.read_buf.drain(..consumed);
                    return msg;
                }
                let n = peer.read(&mut chunk).expect("read from dbus peer");
                assert!(n > 0, "unexpected EOF from dbus server");
                self.read_buf.extend_from_slice(&chunk[..n]);
            }
        }

        fn call(
            &mut self,
            path: &str,
            interface: &str,
            member: &str,
            body: Vec<Value>,
        ) -> (Message, Vec<Message>) {
            let serial = self.next_serial;
            self.next_serial += 1;
            let mut msg = Message::method_call(SECRETS_BUS_NAME, path, interface, member);
            msg.serial = serial;
            msg.sender = Some(":1.42".to_string());
            msg.body = body;
            let encoded = msg.encode().expect("encode dbus request");
            let peer = self.peer.as_mut().expect("peer open");
            peer.write_all(&encoded).expect("write dbus request");
            peer.flush().expect("flush dbus request");

            let mut signals = Vec::new();
            loop {
                let incoming = self.read_next_message();
                match incoming.kind {
                    MessageType::Signal => signals.push(incoming),
                    MessageType::MethodReturn | MessageType::Error => {
                        assert_eq!(incoming.reply_serial, Some(serial));
                        return (incoming, signals);
                    }
                    other => panic!("unexpected message type: {other:?}"),
                }
            }
        }
    }

    impl Drop for TestHarness {
        fn drop(&mut self) {
            self.peer.take();
            if let Some(handle) = self.runner_thread.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn open_session_plain_dh_and_unsupported_algorithm() {
        let mut h = TestHarness::new("open_session");

        // Unsupported algorithm -> NotSupported
        let (err_reply, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "OpenSession",
            vec![
                Value::String("rot13".to_string()),
                Value::Variant(Box::new(Value::String(String::new()))),
            ],
        );
        assert_eq!(err_reply.kind, MessageType::Error);
        assert_eq!(err_reply.error_name.as_deref(), Some(ERR_NOT_SUPPORTED));

        // Plain session
        let (plain_reply, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "OpenSession",
            vec![
                Value::String("plain".to_string()),
                Value::Variant(Box::new(Value::String(String::new()))),
            ],
        );
        assert_eq!(plain_reply.kind, MessageType::MethodReturn);
        assert_eq!(plain_reply.body.len(), 2);
        assert_eq!(
            plain_reply.body[0],
            Value::Variant(Box::new(Value::String(String::new())))
        );
        let Value::ObjectPath(plain_session_path) = plain_reply.body[1].clone() else {
            panic!("expected ObjectPath");
        };
        assert_eq!(plain_session_path, "/org/freedesktop/secrets/session/s1");

        // DH-IETF1024 session
        let p = BigUint::parse_bytes(IETF1024_PRIME_HEX.as_bytes(), 16).unwrap();
        let g = BigUint::from(2u8);
        let mut client_priv_bytes = [0u8; 128];
        getrandom::fill(&mut client_priv_bytes).unwrap();
        let mut client_priv = BigUint::from_bytes_be(&client_priv_bytes);
        if client_priv < g {
            client_priv += &g;
        }
        let client_pub = g.modpow(&client_priv, &p);

        let (dh_reply, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "OpenSession",
            vec![
                Value::String("dh-ietf1024-sha256-aes128-cbc-pkcs7".to_string()),
                Value::Variant(Box::new(byte_array(client_pub.to_bytes_be()))),
            ],
        );
        assert_eq!(dh_reply.kind, MessageType::MethodReturn);
        let Value::Variant(server_pub_val) = &dh_reply.body[0] else {
            panic!("expected Variant server public key");
        };
        let server_pub_bytes = parse_byte_array(server_pub_val).expect("byte array");
        let Value::ObjectPath(dh_session_path) = dh_reply.body[1].clone() else {
            panic!("expected ObjectPath");
        };
        assert_eq!(dh_session_path, "/org/freedesktop/secrets/session/s2");

        // Derive client AES key
        let server_pub = BigUint::from_bytes_be(&server_pub_bytes);
        let shared = server_pub.modpow(&client_priv, &p).to_bytes_be();
        let mut shared_128 = [0u8; 128];
        shared_128[128 - shared.len()..].copy_from_slice(&shared);
        let mut aes_key = [0u8; 16];
        Hkdf::<Sha256>::new(None, &shared_128)
            .expand(&[], &mut aes_key)
            .unwrap();

        // Encrypt item secret on client and create item via default alias
        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).unwrap();
        let ct = cbc::Encryptor::<Aes128>::new_from_slices(&aes_key, &iv)
            .unwrap()
            .encrypt_padded_vec::<Pkcs7>(b"dh-protected-token");

        let props = Value::dict_sv(vec![
            (
                "org.freedesktop.Secret.Item.Label".to_string(),
                Value::String("DH Item".to_string()),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes".to_string(),
                dict_ss(&BTreeMap::from([("service".to_string(), "gh".to_string())])),
            ),
        ]);
        let secret = secret_struct(
            &dh_session_path,
            iv.to_vec(),
            ct,
            "text/plain".to_string(),
        );
        let (create_reply, create_signals) = h.call(
            "/org/freedesktop/secrets/aliases/default",
            IFACE_COLLECTION,
            "CreateItem",
            vec![props, secret, Value::Boolean(false)],
        );
        assert_eq!(create_reply.kind, MessageType::MethodReturn);
        let Value::ObjectPath(item_path_str) = create_reply.body[0].clone() else {
            panic!("expected item path");
        };
        assert!(item_path_str.starts_with("/org/freedesktop/secrets/collection/default/"));
        assert_eq!(create_reply.body[1], Value::ObjectPath("/".to_string()));
        assert_eq!(create_signals.len(), 1);
        assert_eq!(create_signals[0].member.as_deref(), Some("ItemCreated"));
        assert_eq!(
            create_signals[0].path.as_deref(),
            Some("/org/freedesktop/secrets/collection/default")
        );

        // GetSecret returns encrypted payload readable with client AES key
        let (get_reply, _) = h.call(
            &item_path_str,
            IFACE_ITEM,
            "GetSecret",
            vec![Value::ObjectPath(dh_session_path.clone())],
        );
        assert_eq!(get_reply.kind, MessageType::MethodReturn);
        let (got_session, got_iv, got_ct, got_ct_type) =
            parse_secret_struct(&get_reply.body[0]).unwrap();
        assert_eq!(got_session, dh_session_path);
        assert_eq!(got_ct_type, "text/plain");
        let decrypted = cbc::Decryptor::<Aes128>::new_from_slices(&aes_key, &got_iv)
            .unwrap()
            .decrypt_padded_vec::<Pkcs7>(&got_ct)
            .unwrap();
        assert_eq!(decrypted, b"dh-protected-token");

        // Close session unexports session and future GetSecret returns NoSession
        let (close_reply, _) = h.call(&dh_session_path, IFACE_SESSION, "Close", Vec::new());
        assert_eq!(close_reply.kind, MessageType::MethodReturn);

        let (close_again, _) = h.call(&dh_session_path, IFACE_SESSION, "Close", Vec::new());
        assert_eq!(close_again.kind, MessageType::Error);
        assert_eq!(close_again.error_name.as_deref(), Some(ERR_UNKNOWN_OBJECT));

        let (no_sess_reply, _) = h.call(
            &item_path_str,
            IFACE_ITEM,
            "GetSecret",
            vec![Value::ObjectPath(dh_session_path)],
        );
        assert_eq!(no_sess_reply.kind, MessageType::Error);
        assert_eq!(no_sess_reply.error_name.as_deref(), Some(ERR_NO_SESSION));
    }

    #[test]
    fn crud_search_aliases_properties_and_deletion_signals() {
        let mut h = TestHarness::new("crud");

        // ReadAlias("default") returns canonical default collection
        let (alias_reply, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "ReadAlias",
            vec![Value::String("default".to_string())],
        );
        assert_eq!(
            alias_reply.body,
            vec![Value::ObjectPath(
                "/org/freedesktop/secrets/collection/default".to_string()
            )]
        );
        let (missing_alias, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "ReadAlias",
            vec![Value::String("nonexistent".to_string())],
        );
        assert_eq!(missing_alias.body, vec![Value::ObjectPath("/".to_string())]);

        // Open plain session
        let (sess_reply, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "OpenSession",
            vec![
                Value::String("plain".to_string()),
                Value::Variant(Box::new(Value::String(String::new()))),
            ],
        );
        let Value::ObjectPath(sess_path) = sess_reply.body[1].clone() else {
            panic!("expected session path");
        };

        // CreateItem in default collection
        let attrs1 = BTreeMap::from([
            ("service".to_string(), "microbox-test".to_string()),
            ("user".to_string(), "alice".to_string()),
        ]);
        let (ci_reply, ci_sigs) = h.call(
            "/org/freedesktop/secrets/collection/default",
            IFACE_COLLECTION,
            "CreateItem",
            vec![
                Value::dict_sv(vec![
                    (
                        "org.freedesktop.Secret.Item.Label".to_string(),
                        Value::String("Test Token".to_string()),
                    ),
                    (
                        "org.freedesktop.Secret.Item.Attributes".to_string(),
                        dict_ss(&attrs1),
                    ),
                ]),
                secret_struct(
                    &sess_path,
                    Vec::new(),
                    b"my-token-123".to_vec(),
                    "text/plain".to_string(),
                ),
                Value::Boolean(false),
            ],
        );
        assert_eq!(ci_reply.kind, MessageType::MethodReturn);
        let Value::ObjectPath(item_path_str) = ci_reply.body[0].clone() else {
            panic!("expected item path");
        };
        assert_eq!(ci_sigs.len(), 1);
        assert_eq!(ci_sigs[0].member.as_deref(), Some("ItemCreated"));

        // SearchItems on Service and Collection
        let search_filter = dict_ss(&BTreeMap::from([("user".to_string(), "alice".to_string())]));
        let (svc_search, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "SearchItems",
            vec![search_filter.clone()],
        );
        assert_eq!(
            svc_search.body,
            vec![
                object_path_array(vec![item_path_str.clone()]),
                object_path_array(Vec::new()),
            ]
        );
        let (col_search, _) = h.call(
            "/org/freedesktop/secrets/collection/default",
            IFACE_COLLECTION,
            "SearchItems",
            vec![search_filter],
        );
        assert_eq!(
            col_search.body,
            vec![object_path_array(vec![item_path_str.clone()])]
        );

        // GetSecrets skips nonexistent paths and returns existing item
        let (gs_reply, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "GetSecrets",
            vec![
                object_path_array(vec![
                    item_path_str.clone(),
                    "/org/freedesktop/secrets/collection/default/missing".to_string(),
                ]),
                Value::ObjectPath(sess_path.clone()),
            ],
        );
        assert_eq!(gs_reply.kind, MessageType::MethodReturn);
        let Value::Array { elem_sig, items } = &gs_reply.body[0] else {
            panic!("expected dict array");
        };
        assert_eq!(elem_sig, "{o(oayays)}");
        assert_eq!(items.len(), 1);
        let Value::DictEntry(k, v) = &items[0] else {
            panic!("expected DictEntry");
        };
        assert_eq!(**k, Value::ObjectPath(item_path_str.clone()));
        assert_eq!(
            **v,
            secret_struct(
                &sess_path,
                Vec::new(),
                b"my-token-123".to_vec(),
                "text/plain".to_string(),
            )
        );

        // SetSecret updates item and emits ItemChanged
        let (ss_reply, ss_sigs) = h.call(
            &item_path_str,
            IFACE_ITEM,
            "SetSecret",
            vec![secret_struct(
                &sess_path,
                Vec::new(),
                b"updated-token-456".to_vec(),
                "application/json".to_string(),
            )],
        );
        assert_eq!(ss_reply.kind, MessageType::MethodReturn);
        assert_eq!(ss_sigs.len(), 1);
        assert_eq!(ss_sigs[0].member.as_deref(), Some("ItemChanged"));

        let (get_sec_reply, _) = h.call(
            &item_path_str,
            IFACE_ITEM,
            "GetSecret",
            vec![Value::ObjectPath(sess_path.clone())],
        );
        assert_eq!(
            get_sec_reply.body,
            vec![secret_struct(
                &sess_path,
                Vec::new(),
                b"updated-token-456".to_vec(),
                "application/json".to_string(),
            )]
        );

        // Properties.Get / Set / ReadOnly checks on Item
        let (set_lbl, _) = h.call(
            &item_path_str,
            PROPERTIES_INTERFACE,
            "Set",
            vec![
                Value::String(IFACE_ITEM.to_string()),
                Value::String("Label".to_string()),
                Value::Variant(Box::new(Value::String("Renamed Item".to_string()))),
            ],
        );
        assert_eq!(set_lbl.kind, MessageType::MethodReturn);

        let new_attrs = BTreeMap::from([("env".to_string(), "prod".to_string())]);
        let (set_attrs, _) = h.call(
            &item_path_str,
            PROPERTIES_INTERFACE,
            "Set",
            vec![
                Value::String(IFACE_ITEM.to_string()),
                Value::String("Attributes".to_string()),
                Value::Variant(Box::new(dict_ss(&new_attrs))),
            ],
        );
        assert_eq!(set_attrs.kind, MessageType::MethodReturn);

        let (get_lbl, _) = h.call(
            &item_path_str,
            PROPERTIES_INTERFACE,
            "Get",
            vec![
                Value::String(IFACE_ITEM.to_string()),
                Value::String("Label".to_string()),
            ],
        );
        assert_eq!(
            get_lbl.body,
            vec![Value::Variant(Box::new(Value::String(
                "Renamed Item".to_string()
            )))]
        );

        let (ro_err, _) = h.call(
            &item_path_str,
            PROPERTIES_INTERFACE,
            "Set",
            vec![
                Value::String(IFACE_ITEM.to_string()),
                Value::String("Locked".to_string()),
                Value::Variant(Box::new(Value::Boolean(true))),
            ],
        );
        assert_eq!(ro_err.kind, MessageType::Error);
        assert_eq!(ro_err.error_name.as_deref(), Some(ERR_PROPERTY_READ_ONLY));

        // Item.Delete unexports item and emits ItemDeleted
        let (del_item_reply, del_item_sigs) =
            h.call(&item_path_str, IFACE_ITEM, "Delete", Vec::new());
        assert_eq!(del_item_reply.body, vec![Value::ObjectPath("/".to_string())]);
        assert_eq!(del_item_sigs.len(), 1);
        assert_eq!(del_item_sigs[0].member.as_deref(), Some("ItemDeleted"));

        let (after_del_err, _) = h.call(
            &item_path_str,
            IFACE_ITEM,
            "GetSecret",
            vec![Value::ObjectPath(sess_path.clone())],
        );
        assert_eq!(after_del_err.kind, MessageType::Error);
        assert_eq!(after_del_err.error_name.as_deref(), Some(ERR_UNKNOWN_OBJECT));

        // CreateCollection with alias + invalid alias rejection + SetAlias + Delete via alias emits canonical path
        let (bad_alias_err, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "CreateCollection",
            vec![Value::dict_sv(Vec::new()), Value::String("bad/alias".to_string())],
        );
        assert_eq!(bad_alias_err.kind, MessageType::Error);
        assert_eq!(bad_alias_err.error_name.as_deref(), Some(ERR_INVALID_ARGS));

        let (cc_reply, cc_sigs) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "CreateCollection",
            vec![
                Value::dict_sv(vec![(
                    "org.freedesktop.Secret.Collection.Label".to_string(),
                    Value::String("Work".to_string()),
                )]),
                Value::String("work".to_string()),
            ],
        );
        assert_eq!(cc_reply.kind, MessageType::MethodReturn);
        let Value::ObjectPath(work_col_path) = cc_reply.body[0].clone() else {
            panic!("expected collection path");
        };
        assert_eq!(cc_sigs.len(), 1);
        assert_eq!(cc_sigs[0].member.as_deref(), Some("CollectionCreated"));
        assert_eq!(
            cc_sigs[0].body,
            vec![Value::ObjectPath(work_col_path.clone())]
        );

        // SetAlias("alt_work", work_col_path) and SetAlias validation
        let (bad_set_alias, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "SetAlias",
            vec![
                Value::String("bad-name".to_string()),
                Value::ObjectPath(work_col_path.clone()),
            ],
        );
        assert_eq!(bad_set_alias.error_name.as_deref(), Some(ERR_INVALID_ARGS));

        let (sa_reply, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "SetAlias",
            vec![
                Value::String("alt_work".to_string()),
                Value::ObjectPath(work_col_path.clone()),
            ],
        );
        assert_eq!(sa_reply.kind, MessageType::MethodReturn);
        let (read_alt, _) = h.call(
            SECRETS_SERVICE_PATH,
            IFACE_SERVICE,
            "ReadAlias",
            vec![Value::String("alt_work".to_string())],
        );
        assert_eq!(read_alt.body, vec![Value::ObjectPath(work_col_path.clone())]);

        // Create an item inside work collection, then delete work collection via alias path
        let (work_item_reply, _) = h.call(
            &work_col_path,
            IFACE_COLLECTION,
            "CreateItem",
            vec![
                Value::dict_sv(Vec::new()),
                secret_struct(
                    &sess_path,
                    Vec::new(),
                    b"work-secret".to_vec(),
                    "text/plain".to_string(),
                ),
                Value::Boolean(false),
            ],
        );
        let Value::ObjectPath(work_item_path) = work_item_reply.body[0].clone() else {
            panic!("expected work item path");
        };

        let (del_col_reply, del_col_sigs) = h.call(
            "/org/freedesktop/secrets/aliases/work",
            IFACE_COLLECTION,
            "Delete",
            Vec::new(),
        );
        assert_eq!(del_col_reply.body, vec![Value::ObjectPath("/".to_string())]);
        assert_eq!(del_col_sigs.len(), 1);
        assert_eq!(del_col_sigs[0].member.as_deref(), Some("CollectionDeleted"));
        // Must emit canonical collection path, not alias path!
        assert_eq!(
            del_col_sigs[0].body,
            vec![Value::ObjectPath(work_col_path.clone())]
        );
        for deleted_path in [
            work_col_path.as_str(),
            work_item_path.as_str(),
            "/org/freedesktop/secrets/aliases/work",
            "/org/freedesktop/secrets/aliases/alt_work",
        ] {
            let (err_reply, _) = h.call(
                deleted_path,
                PROPERTIES_INTERFACE,
                "GetAll",
                vec![Value::String(String::new())],
            );
            assert_eq!(err_reply.kind, MessageType::Error);
            assert_eq!(err_reply.error_name.as_deref(), Some(ERR_UNKNOWN_OBJECT));
        }
    }
}
