use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mcp_pulse_core::config::manifest_cache::{
    read_manifest_validated, write_manifest_atomic, DiskManifest, MANIFEST_CACHE_SCHEMA_VERSION,
};
use mcp_pulse_core::model::classifier::SafetyClass;
use mcp_pulse_core::model::fingerprint::load_or_create_salt;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_ipc::broker_protocol::{BrokerPoolStatsDto, BrokerReport, ProxyInstanceStateDto};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_JSONRPC, GLOBAL_BROKER_BUDGET_BYTES, STREAM_FIN_TIMEOUT_SECS,
};
use serde_json::{json, Value};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::auth::AuthSession;
use crate::child::{
    spawn_upstream_child, UpstreamChildHandle, UpstreamLaunchSpec, UpstreamStdoutEvent,
};
use crate::epoch::BrokerEpochFile;
use crate::pool::{
    check_6_share_gates, ClientSessionInfo, InFlightCall, PendingUpstreamRequest, PoolInstance,
    PoolKey, PoolState, QueuedCall, ReportQueue, ServerLock, ShareMode, MAX_IN_FLIGHT_PER_INSTANCE,
};
use crate::BrokerConfig;
use mcp_pulse_core::fs_sync::RotatingLogWriter;

pub struct StubSessionWriter {
    pub info: ClientSessionInfo,
    pub server_id: String,
    pub config_version: u64,
    pub manifest_path: PathBuf,
    pub writer_tx: mpsc::UnboundedSender<(u32, u8, Vec<u8>)>,
}

pub struct BrokerCore {
    pub config: BrokerConfig,
    pub paths: AppPaths,
    pub salt: [u8; 32],
    pub epoch: String,
    pub broker_pid: u32,
    pub epoch_file: BrokerEpochFile,
    pub budget: GlobalByteBudget,
    pub stderr_logger: RotatingLogWriter,
    pub reports: ReportQueue,
    pub sessions: Mutex<HashMap<Uuid, StubSessionWriter>>,
    pub pool: Mutex<PoolState>,
    pub drain_mode: AtomicBool,
    pub shutdown_tx: watch::Sender<bool>,
}

impl BrokerCore {
    pub fn new(
        config: BrokerConfig,
        paths: AppPaths,
        epoch: String,
        broker_pid: u32,
        epoch_file: BrokerEpochFile,
        stderr_logger: RotatingLogWriter,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        let salt = load_or_create_salt(&paths.salt_path).unwrap_or([0u8; 32]);
        Self {
            config,
            paths,
            salt,
            epoch,
            broker_pid,
            epoch_file,
            budget: GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES),
            stderr_logger,
            reports: ReportQueue::new(),
            sessions: Mutex::new(HashMap::new()),
            pool: Mutex::new(PoolState::new()),
            drain_mode: AtomicBool::new(false),
            shutdown_tx,
        }
    }

    pub fn pool_stats(&self) -> BrokerPoolStatsDto {
        let active_stub_config_versions = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut map = std::collections::BTreeMap::<String, u64>::new();
            for s in sessions.values() {
                map.entry(s.server_id.clone())
                    .and_modify(|v| *v = (*v).max(s.config_version))
                    .or_insert(s.config_version);
            }
            map
        };
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let mut stats = pool.build_stats(self.broker_pid, &self.epoch);
        stats.active_stub_config_versions = active_stub_config_versions;
        stats
    }

    pub fn register_session(
        &self,
        auth: &AuthSession,
        config_version: u64,
        writer_tx: mpsc::UnboundedSender<(u32, u8, Vec<u8>)>,
    ) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.insert(
            auth.session_id,
            StubSessionWriter {
                info: ClientSessionInfo {
                    session_id: auth.session_id,
                    client: auth.client.clone(),
                    kernel_cwd: auth.kernel_cwd.clone(),
                    capabilities: json!({}),
                    protocol_version: None,
                },
                server_id: auth.server_id.clone(),
                config_version,
                manifest_path: auth.manifest_path.clone(),
                writer_tx,
            },
        );
    }

    pub fn unregister_session(&self, session_id: Uuid) {
        {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.remove(&session_id);
        }
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        for inst in pool.instances.values_mut() {
            inst.attached_sessions.remove(&session_id);
            inst.warming_waiters.retain(|w| w.session_id != session_id);
            inst.fifo_queue.retain(|q| q.session_id != session_id);
        }
        pool.server_locks
            .retain(|_, lock| lock.owner_session_id != session_id);
        pool.displaced_sessions
            .retain(|(_, sid), _| *sid != session_id);
    }

    pub fn send_jsonrpc_to_session(&self, session_id: Uuid, stream_id: u32, val: &Value) {
        let Ok(bytes) = serde_json::to_vec(val) else {
            return;
        };
        let tx = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.get(&session_id).map(|s| s.writer_tx.clone())
        };
        if let Some(tx) = tx {
            let _ = tx.send((stream_id, FLAG_JSONRPC, bytes));
        }
    }

    /// Marks warm/active instances for `server_id` as `dirty_draining = true` immediately
    /// without blocking on JSON-RPC I/O, so `control.rs` replies `Ack` in `< 100ms`.
    pub fn invalidate_config(self: &Arc<Self>, server_id: &str, config_version: u64) {
        let mut to_terminate_now = Vec::new();
        let mut to_drain = Vec::new();

        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<PoolKey> = pool
                .instances
                .keys()
                .filter(|k| pool_key_server_id(k) == server_id)
                .cloned()
                .collect();

            for k in keys {
                if let Some(mut inst) = pool.instances.remove(&k) {
                    inst.dirty_draining = true;
                    inst.state = ProxyInstanceStateDto::DirtyDraining;
                    inst.dirty_marked_at = Some(Instant::now());
                    inst.config_version = config_version;

                    // Fail any queued/unstarted calls cleanly or wait? No, reject unstarted queued calls
                    // with retryable notice or cancel only if draining: wait, if in_flight == 0 kill immediately!
                    if inst.in_flight.is_empty() && inst.warming_waiters.is_empty() {
                        if let Some(child) = inst.child.take() {
                            to_terminate_now.push(child);
                        }
                    } else {
                        let iid = inst.instance_id;
                        pool.draining.insert(iid, inst);
                        to_drain.push(iid);
                    }
                }
            }
        }

        // Remove stale disk manifest so fresh config recaptures manifest cleanly.
        let _ = fs::remove_file(self.paths.manifest_cache_path(server_id));

        for child in to_terminate_now {
            tokio::spawn(async move {
                child.terminate_gracefully().await;
            });
        }

        for iid in to_drain {
            let core = Arc::clone(self);
            tokio::spawn(async move {
                drain_dirty_instance(core, iid).await;
            });
        }
    }

    pub fn wake_server(self: &Arc<Self>, server_id: &str, cwd_override: Option<String>) {
        if self.drain_mode.load(Ordering::Acquire) {
            return;
        }
        let Ok(spec) = UpstreamLaunchSpec::load_from_state_db(
            &self.paths.state_db_path,
            server_id,
            &self.salt,
        ) else {
            return;
        };
        let safety_class = SafetyClass::from_str_lossy(&spec.record.safety_class)
            .as_str()
            .to_string();
        let share_mode = ShareMode::parse(&spec.record.share_mode);
        let cwd = cwd_override.unwrap_or_else(|| self.paths.data_dir.display().to_string());
        let key = match share_mode {
            ShareMode::SharedGlobal => PoolKey::SharedGlobal {
                server_id: server_id.to_string(),
                secret_scope_digest: spec.secret_scope_digest.clone(),
            },
            ShareMode::LazyOnlyNoShare => PoolKey::LazyOnly {
                server_id: server_id.to_string(),
                session_id: Uuid::nil(),
            },
            ShareMode::IsolatePerCwd => PoolKey::IsolatePerCwd {
                server_id: server_id.to_string(),
                cwd: cwd.clone(),
            },
        };

        let should_spawn = {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let inst = pool.instances.entry(key.clone()).or_insert_with(|| {
                PoolInstance::new(
                    key.clone(),
                    server_id.to_string(),
                    spec.record.server_name.clone(),
                    safety_class.clone(),
                    share_mode,
                    (share_mode != ShareMode::SharedGlobal).then_some(cwd.clone()),
                    Duration::from_secs((spec.record.idle_minutes.max(1) as u64) * 60).min(
                        self.config
                            .default_idle_timeout
                            .max(Duration::from_secs(60)),
                    ),
                    Duration::from_secs(spec.record.call_timeout_secs.max(5) as u64),
                )
            });
            inst.safety_class = safety_class;
            inst.unhealthy_until = None;
            inst.unhealthy_reason = None;
            inst.crash_times.clear();
            if inst.state == ProxyInstanceStateDto::Sleeping
                || inst.state == ProxyInstanceStateDto::Unhealthy
            {
                inst.state = ProxyInstanceStateDto::Warming;
                inst.warming_started_at = Some(Instant::now());
                Some(inst.instance_id)
            } else {
                None
            }
        };

        if let Some(iid) = should_spawn {
            let core = Arc::clone(self);
            let sid = server_id.to_string();
            tokio::spawn(async move {
                wake_instance_task(core, iid, sid, false, Vec::new()).await;
            });
        }
    }

    pub fn sleep_server(self: &Arc<Self>, server_id: &str) {
        let mut children = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            for (k, inst) in pool.instances.iter_mut() {
                if pool_key_server_id(k) == server_id {
                    if let Some(child) = inst.child.take() {
                        children.push(child);
                    }
                    inst.state = ProxyInstanceStateDto::Sleeping;
                    inst.rusage_prev.clear();
                    inst.idle_since = None;
                }
            }
            if pool.total_in_flight_for_server(server_id) == 0 {
                pool.server_locks.remove(server_id);
            }
        }
        for child in children {
            tokio::spawn(async move {
                child.terminate_gracefully().await;
            });
        }
    }

    pub async fn break_server_lock(&self, server_id: &str) {
        let mut children = Vec::new();
        let mut fail_calls = Vec::new();

        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old_lock) = pool.server_locks.remove(server_id) {
                pool.displaced_sessions.insert(
                    (server_id.to_string(), old_lock.owner_session_id),
                    "manual_break_lock".to_string(),
                );
            }

            for (k, inst) in pool.instances.iter_mut() {
                if pool_key_server_id(k) == server_id {
                    if let Some(child) = inst.child.take() {
                        children.push(child);
                    }
                    inst.state = ProxyInstanceStateDto::Sleeping;
                    inst.warming_started_at = None;
                    inst.rusage_prev.clear();
                    inst.idle_since = None;
                    inst.progress_token_to_up_id.clear();
                    for (_, w) in inst.internal_waiters.drain() {
                        drop(w);
                    }
                    for (_, slot) in inst.in_flight.drain() {
                        if !slot.cancelled {
                            fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                        }
                    }
                    for q in inst.fifo_queue.drain(..) {
                        fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                    }
                    for w in inst.warming_waiters.drain(..) {
                        fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                    }
                }
            }

            let draining_ids: Vec<Uuid> = pool
                .draining
                .iter()
                .filter(|(_, inst)| inst.server_id == server_id)
                .map(|(&iid, _)| iid)
                .collect();
            for iid in draining_ids {
                if let Some(mut inst) = pool.draining.remove(&iid) {
                    if let Some(child) = inst.child.take() {
                        children.push(child);
                    }
                    inst.progress_token_to_up_id.clear();
                    for (_, w) in inst.internal_waiters.drain() {
                        drop(w);
                    }
                    for (_, slot) in inst.in_flight.drain() {
                        if !slot.cancelled {
                            fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                        }
                    }
                    for q in inst.fifo_queue.drain(..) {
                        fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                    }
                    for w in inst.warming_waiters.drain(..) {
                        fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                    }
                }
            }
        }

        for (sid, stid, did) in fail_calls {
            send_jsonrpc_err(
                self,
                sid,
                stid,
                did,
                -32000,
                "Server lock manually released",
            );
        }

        let mut join_set = JoinSet::new();
        for child in children {
            join_set.spawn(async move {
                child.terminate_gracefully().await;
            });
        }
        while join_set.join_next().await.is_some() {}
    }

    pub async fn enter_drain_mode(&self, timeout_secs: u32) {
        self.drain_mode.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(timeout_secs as u64);

        loop {
            let all_idle = {
                let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                pool.instances
                    .values()
                    .chain(pool.draining.values())
                    .all(|inst| inst.in_flight.is_empty())
            };
            if all_idle || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let mut children = Vec::new();
        let mut fail_calls = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.server_locks.clear();
            pool.displaced_sessions.clear();
            let PoolState {
                instances,
                draining,
                ..
            } = &mut *pool;

            for inst in instances.values_mut() {
                if let Some(child) = inst.child.take() {
                    children.push(child);
                }
                inst.state = ProxyInstanceStateDto::Sleeping;
                inst.warming_started_at = None;
                inst.rusage_prev.clear();
                inst.idle_since = None;
                inst.progress_token_to_up_id.clear();
                for (_, w) in inst.internal_waiters.drain() {
                    drop(w);
                }
                for (_, slot) in inst.in_flight.drain() {
                    if !slot.cancelled {
                        fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                    }
                }
                for q in inst.fifo_queue.drain(..) {
                    fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                }
                for w in inst.warming_waiters.drain(..) {
                    fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                }
            }
            for (_, mut inst) in draining.drain() {
                if let Some(child) = inst.child.take() {
                    children.push(child);
                }
                inst.progress_token_to_up_id.clear();
                for (_, w) in inst.internal_waiters.drain() {
                    drop(w);
                }
                for (_, slot) in inst.in_flight.drain() {
                    if !slot.cancelled {
                        fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                    }
                }
                for q in inst.fifo_queue.drain(..) {
                    fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                }
                for w in inst.warming_waiters.drain(..) {
                    fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                }
            }
        }

        for (sid, stid, did) in fail_calls {
            send_jsonrpc_err(
                self,
                sid,
                stid,
                did,
                -32000,
                "Broker is draining for shutdown",
            );
        }

        let mut join_set = JoinSet::new();
        for child in children {
            join_set.spawn(async move {
                child.terminate_gracefully().await;
            });
        }
        while join_set.join_next().await.is_some() {}

        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.server_locks.clear();
    }

    pub fn refresh_manifest(self: &Arc<Self>, server_id: &str) {
        let _ = fs::remove_file(self.paths.manifest_cache_path(server_id));
        let awake_instance = {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.instances
                .iter_mut()
                .find(|(k, i)| {
                    pool_key_server_id(k) == server_id && i.state == ProxyInstanceStateDto::Active
                })
                .map(|(_, i)| i.instance_id)
        };
        if let Some(iid) = awake_instance {
            let core = Arc::clone(self);
            let sid = server_id.to_string();
            tokio::spawn(async move {
                let _ = capture_and_persist_manifest(&core, iid, &sid, None).await;
            });
        } else {
            self.wake_server(server_id, None);
        }
    }

    pub async fn terminate_all_children(&self) {
        let mut children = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.server_locks.clear();
            pool.displaced_sessions.clear();
            let PoolState {
                instances,
                draining,
                ..
            } = &mut *pool;
            for inst in instances.values_mut().chain(draining.values_mut()) {
                if let Some(child) = inst.child.take() {
                    children.push(child);
                }
                inst.state = ProxyInstanceStateDto::Sleeping;
            }
        }
        for child in children {
            child.terminate_gracefully().await;
        }
        self.epoch_file.remove_file();
    }
}

pub fn pool_key_server_id(k: &PoolKey) -> &str {
    match k {
        PoolKey::IsolatePerCwd { server_id, .. }
        | PoolKey::LazyOnly { server_id, .. }
        | PoolKey::SharedGlobal { server_id, .. } => server_id,
    }
}

pub async fn handle_stub_connection(core: Arc<BrokerCore>, stream: UnixStream, auth: AuthSession) {
    let (mut reader, mut writer) = stream.into_split();
    let (writer_tx, mut writer_rx) = mpsc::unbounded_channel::<(u32, u8, Vec<u8>)>();
    let (config_version, stub_started_after_wrap) =
        StateDb::open_readonly(&core.paths.state_db_path)
            .ok()
            .and_then(|db| db.get_wrapped_server(&auth.server_id).ok().flatten())
            .map(|rec| {
                let after_wrap =
                    rec.wrapped_at_ms <= 0 || (now_unix_ms() as i64) >= rec.wrapped_at_ms;
                (rec.config_version as u64, after_wrap)
            })
            .unwrap_or((1, true));
    core.register_session(&auth, config_version, writer_tx);
    core.reports.push(BrokerReport::StubConnected {
        server_id: auth.server_id.clone(),
        client: auth.client.clone(),
        config_version,
        stub_started_after_wrap,
        stub_pid: auth.stub_pid,
        stub_start_abstime: auth.stub_start_abstime,
    });

    let write_task = tokio::spawn(async move {
        while let Some((stream_id, flags, payload)) = writer_rx.recv().await {
            if write_chunked_message(&mut writer, stream_id, flags, &payload)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let mut shutdown_rx = core.shutdown_tx.subscribe();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            msg_res = read_chunked_message(
                &mut reader,
                &core.budget,
                DEFAULT_MAX_MESSAGE_SIZE,
                Duration::from_secs(STREAM_FIN_TIMEOUT_SECS),
            ) => {
                match msg_res {
                    Ok(msg) => {
                        if let Ok(json_val) = serde_json::from_slice::<Value>(&msg.payload) {
                            handle_client_jsonrpc(&core, &auth, msg.stream_id, json_val).await;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    core.unregister_session(auth.session_id);
    write_task.abort();
}

async fn handle_client_jsonrpc(
    core: &Arc<BrokerCore>,
    auth: &AuthSession,
    stream_id: u32,
    msg: Value,
) {
    let id = msg.get("id").cloned().filter(|v| !v.is_null());
    let method = msg.get("method").and_then(|v| v.as_str()).map(String::from);

    match (id, method) {
        // Response from client to an upstream-initiated request (sampling/elicitation/roots)
        (Some(resp_id), None) => {
            handle_client_response_to_upstream(core, auth.session_id, resp_id, msg);
        }
        // Notification from client
        (None, Some(m)) => {
            if m == "notifications/cancelled" || m == "$/cancelRequest" {
                handle_client_cancel(core, auth.session_id, &msg).await;
            } else if m == "notifications/initialized" {
                // Zero-wake: swallowed when sleeping; already sent on upstream wake.
            } else {
                forward_client_notification_if_awake(core, auth, &msg);
            }
        }
        // Request from client
        (Some(req_id), Some(m)) => {
            if m == "ping" {
                core.send_jsonrpc_to_session(
                    auth.session_id,
                    stream_id,
                    &json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
                );
                return;
            }

            if m == "initialize" {
                let req_proto = msg
                    .pointer("/params/protocolVersion")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let client_caps = msg
                    .pointer("/params/capabilities")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                {
                    let mut sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(sess) = sessions.get_mut(&auth.session_id) {
                        sess.info.capabilities = client_caps;
                        sess.info.protocol_version = req_proto.clone();
                    }
                }

                // Cold-start zero-wake check against manifest_cache/<server_id>.json
                if let Some(cached) =
                    load_valid_disk_manifest(&auth.manifest_path, req_proto.as_deref())
                {
                    let result = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": cached.protocol_version,
                            "capabilities": cached.capabilities,
                            "serverInfo": {
                                "name": auth.server_id,
                                "version": "2.0.0-cached"
                            }
                        }
                    });
                    core.send_jsonrpc_to_session(auth.session_id, stream_id, &result);
                    return;
                }
            }

            if matches!(m.as_str(), "tools/list" | "resources/list" | "prompts/list") {
                let req_proto = {
                    let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    sessions
                        .get(&auth.session_id)
                        .and_then(|s| s.info.protocol_version.clone())
                };
                if let Some(cached) =
                    load_valid_disk_manifest(&auth.manifest_path, req_proto.as_deref())
                {
                    let result_body = match m.as_str() {
                        "tools/list" => json!({ "tools": cached.tools }),
                        "resources/list" => json!({ "resources": cached.resources }),
                        "prompts/list" => json!({ "prompts": cached.prompts }),
                        _ => json!({}),
                    };
                    core.send_jsonrpc_to_session(
                        auth.session_id,
                        stream_id,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": result_body }),
                    );
                    return;
                }
            }

            let mut needs_refresh = false;
            if m == "tools/call" {
                if let Some(tool_name) = msg.pointer("/params/name").and_then(|v| v.as_str()) {
                    if let Some(cached) = load_valid_disk_manifest(&auth.manifest_path, None) {
                        if let Some(arr) = cached.tools.as_array() {
                            if !arr
                                .iter()
                                .any(|t| t.get("name").and_then(|n| n.as_str()) == Some(tool_name))
                            {
                                needs_refresh = true;
                            }
                        }
                    }
                }
            }

            let progress_token = msg.pointer("/params/_meta/progressToken").cloned();
            let is_discovery = matches!(
                m.as_str(),
                "initialize" | "tools/list" | "resources/list" | "prompts/list"
            );
            let call = QueuedCall {
                session_id: auth.session_id,
                stream_id,
                downstream_id: req_id,
                method: m,
                payload_json: msg,
                progress_token,
                queued_at: Instant::now(),
                last_wake_progress_at: Instant::now(),
                wake_progress_step: 0,
                is_discovery,
                needs_manifest_refresh: needs_refresh,
            };
            dispatch_or_queue_call(core, auth, call).await;
        }
        (None, None) => {}
    }
}

fn load_valid_disk_manifest(
    path: &std::path::Path,
    req_proto: Option<&str>,
) -> Option<DiskManifest> {
    read_manifest_validated(path, None, req_proto)
        .ok()
        .flatten()
}

async fn resolve_pool_key_for_auth(
    core: &Arc<BrokerCore>,
    auth: &AuthSession,
) -> Result<
    (
        PoolKey,
        ShareMode,
        Option<String>,
        Duration,
        Duration,
        String,
        String,
    ),
    String,
> {
    let db_path = core.paths.state_db_path.clone();
    let server_id = auth.server_id.clone();
    let salt = core.salt;
    let spec = tokio::task::spawn_blocking(move || {
        UpstreamLaunchSpec::load_from_state_db(&db_path, &server_id, &salt)
    })
    .await
    .map_err(|e| e.to_string())??;

    let safety_class = SafetyClass::from_str_lossy(&spec.record.safety_class)
        .as_str()
        .to_string();

    let de_shared = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.de_shared_servers.contains(&auth.server_id)
    };

    let mut share_mode = ShareMode::parse(&spec.record.share_mode);
    if share_mode == ShareMode::SharedGlobal {
        let env_pairs: Vec<(String, secrecy::SecretString)> = spec
            .env_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if let Err(reason) =
            check_6_share_gates(&spec.record.server_name, &spec.args, &env_pairs, de_shared)
        {
            share_mode = ShareMode::IsolatePerCwd;
            core.reports.push(BrokerReport::DeShareNotice {
                server_id: auth.server_id.clone(),
                reason: reason.to_string(),
            });
        }
    }

    let (key, effective_cwd) = match share_mode {
        ShareMode::IsolatePerCwd => (
            PoolKey::IsolatePerCwd {
                server_id: auth.server_id.clone(),
                cwd: auth.kernel_cwd.clone(),
            },
            Some(auth.kernel_cwd.clone()),
        ),
        ShareMode::LazyOnlyNoShare => (
            PoolKey::LazyOnly {
                server_id: auth.server_id.clone(),
                session_id: auth.session_id,
            },
            Some(auth.kernel_cwd.clone()),
        ),
        ShareMode::SharedGlobal => (
            PoolKey::SharedGlobal {
                server_id: auth.server_id.clone(),
                secret_scope_digest: spec.secret_scope_digest.clone(),
            },
            None,
        ),
    };

    let idle_timeout = if core.config.default_idle_timeout < Duration::from_secs(60) {
        // Test override when short idle timeout is configured.
        core.config.default_idle_timeout
    } else {
        Duration::from_secs((spec.record.idle_minutes.max(1) as u64) * 60)
    };
    let call_timeout = if core.config.default_call_timeout < Duration::from_secs(30) {
        core.config.default_call_timeout
    } else {
        Duration::from_secs(spec.record.call_timeout_secs.max(5) as u64)
    };

    Ok((
        key,
        share_mode,
        effective_cwd,
        idle_timeout,
        call_timeout,
        spec.record.server_name,
        safety_class,
    ))
}

fn is_operational_method(method: &str) -> bool {
    matches!(method, "tools/call" | "resources/read" | "prompts/get")
}

async fn dispatch_or_queue_call(core: &Arc<BrokerCore>, auth: &AuthSession, call: QueuedCall) {
    if core.drain_mode.load(Ordering::Acquire) {
        send_jsonrpc_err(
            core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32000,
            "Broker is draining for shutdown",
        );
        return;
    }

    let resolved = match resolve_pool_key_for_auth(core, auth).await {
        Ok(r) => r,
        Err(msg) => {
            send_jsonrpc_err(
                core,
                call.session_id,
                call.stream_id,
                call.downstream_id,
                -32000,
                &msg,
            );
            return;
        }
    };
    let (key, share_mode, effective_cwd, idle_timeout, call_timeout, server_name, safety_class) =
        resolved;

    let call_stream_id = call.stream_id;
    let call_downstream_id = call.downstream_id.clone();
    let trigger_active_refresh = call.needs_manifest_refresh;
    let is_operational = is_operational_method(&call.method);
    let requires_lock = is_operational
        && SafetyClass::from_str_lossy(&safety_class).requires_single_consumer_lock();
    let mut active_refresh_iid = None;

    enum Action {
        Sent,
        FailFast(i64, String),
        FailServerLocked { owner_host: String, owner_pid: u32 },
        FailSessionDisplaced { reason: String },
        SpawnWake(Uuid, Vec<Arc<UpstreamChildHandle>>),
        Queued,
    }

    let action = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let now_ms = now_unix_ms();

        if core.drain_mode.load(Ordering::Acquire) {
            Action::FailFast(-32000, "Broker is draining for shutdown".to_string())
        } else {
            let mut prior_children = Vec::new();
            let mut lock_reject: Option<Action> = None;

            if requires_lock {
                if let Some(reason) = pool
                    .displaced_sessions
                    .remove(&(auth.server_id.clone(), auth.session_id))
                {
                    lock_reject = Some(Action::FailSessionDisplaced { reason });
                } else {
                    enum LockDecision {
                        Acquire,
                        RefreshOwner,
                        ContendedTransfer(Uuid),
                        Reject { owner_host: String, owner_pid: u32 },
                    }

                    let decision = match pool.server_locks.get(&auth.server_id) {
                        None => LockDecision::Acquire,
                        Some(lock)
                            if lock.owner_session_id == auth.session_id
                                && lock.owner_stub_pid == auth.stub_pid
                                && lock.owner_stub_start_abstime == auth.stub_start_abstime =>
                        {
                            LockDecision::RefreshOwner
                        }
                        Some(lock) => {
                            let total_in_flight = pool.total_in_flight_for_server(&auth.server_id);
                            if total_in_flight == 0
                                && now.duration_since(lock.last_activity_at)
                                    >= core.config.contended_idle_release
                            {
                                LockDecision::ContendedTransfer(lock.owner_session_id)
                            } else {
                                LockDecision::Reject {
                                    owner_host: lock.owner_host_label.clone(),
                                    owner_pid: lock.owner_stub_pid,
                                }
                            }
                        }
                    };

                    match decision {
                        LockDecision::Acquire => {
                            pool.server_locks.insert(
                                auth.server_id.clone(),
                                ServerLock {
                                    server_id: auth.server_id.clone(),
                                    owner_session_id: auth.session_id,
                                    owner_host_label: auth.owner_host_label.clone(),
                                    owner_stub_pid: auth.stub_pid,
                                    owner_stub_start_abstime: auth.stub_start_abstime,
                                    owner_euid: auth.owner_euid,
                                    acquired_at: now,
                                    acquired_at_unix_ms: now_ms,
                                    last_activity_at: now,
                                    last_activity_unix_ms: now_ms,
                                    broker_epoch: core.epoch.clone(),
                                },
                            );
                        }
                        LockDecision::RefreshOwner => {
                            if let Some(lock) = pool.server_locks.get_mut(&auth.server_id) {
                                lock.last_activity_at = now;
                                lock.last_activity_unix_ms = now_ms;
                            }
                        }
                        LockDecision::ContendedTransfer(old_owner_session_id) => {
                            pool.displaced_sessions.insert(
                                (auth.server_id.clone(), old_owner_session_id),
                                "displaced_by_other_client".to_string(),
                            );
                            let old_keys: Vec<PoolKey> = pool
                                .instances
                                .keys()
                                .filter(|k| pool_key_server_id(k) == auth.server_id)
                                .cloned()
                                .collect();
                            for k in old_keys {
                                if let Some(mut old_inst) = pool.instances.remove(&k) {
                                    old_inst.internal_waiters.clear();
                                    old_inst.progress_token_to_up_id.clear();
                                    if let Some(child) = old_inst.child.take() {
                                        prior_children.push(child);
                                    }
                                }
                            }
                            pool.server_locks.insert(
                                auth.server_id.clone(),
                                ServerLock {
                                    server_id: auth.server_id.clone(),
                                    owner_session_id: auth.session_id,
                                    owner_host_label: auth.owner_host_label.clone(),
                                    owner_stub_pid: auth.stub_pid,
                                    owner_stub_start_abstime: auth.stub_start_abstime,
                                    owner_euid: auth.owner_euid,
                                    acquired_at: now,
                                    acquired_at_unix_ms: now_ms,
                                    last_activity_at: now,
                                    last_activity_unix_ms: now_ms,
                                    broker_epoch: core.epoch.clone(),
                                },
                            );
                        }
                        LockDecision::Reject {
                            owner_host,
                            owner_pid,
                        } => {
                            lock_reject = Some(Action::FailServerLocked {
                                owner_host,
                                owner_pid,
                            });
                        }
                    }
                }
            }

            if let Some(reject_action) = lock_reject {
                reject_action
            } else {
                let inst = pool.instances.entry(key.clone()).or_insert_with(|| {
                    PoolInstance::new(
                        key.clone(),
                        auth.server_id.clone(),
                        server_name,
                        safety_class.clone(),
                        share_mode,
                        effective_cwd,
                        idle_timeout,
                        call_timeout,
                    )
                });
                inst.safety_class = safety_class;
                inst.attached_sessions.insert(auth.session_id);
                if !inst.attached_clients.iter().any(|c| c == &auth.client) {
                    inst.attached_clients.push(auth.client.clone());
                }
                inst.last_rpc_activity = now;
                inst.last_call_unix_ms = Some(now_ms);
                inst.idle_since = None;

                if let Some(until) = inst.unhealthy_until {
                    if now < until {
                        Action::FailFast(
                            -32000,
                            inst.unhealthy_reason.clone().unwrap_or_else(|| {
                                "MCP server circuit breaker open (ServerUnhealthy)".into()
                            }),
                        )
                    } else {
                        inst.unhealthy_until = None;
                        inst.unhealthy_reason = None;
                        inst.crash_times.clear();
                        inst.state = ProxyInstanceStateDto::Warming;
                        inst.warming_started_at = Some(now);
                        inst.warming_waiters.push(call);
                        Action::SpawnWake(inst.instance_id, prior_children)
                    }
                } else {
                    match inst.state {
                        ProxyInstanceStateDto::Sleeping | ProxyInstanceStateDto::Unhealthy => {
                            inst.state = ProxyInstanceStateDto::Warming;
                            inst.warming_started_at = Some(now);
                            inst.warming_waiters.push(call);
                            Action::SpawnWake(inst.instance_id, prior_children)
                        }
                        ProxyInstanceStateDto::Warming => {
                            inst.warming_waiters.push(call);
                            Action::Queued
                        }
                        ProxyInstanceStateDto::Active => {
                            if trigger_active_refresh {
                                active_refresh_iid = Some(inst.instance_id);
                            }
                            if inst.in_flight.len() < MAX_IN_FLIGHT_PER_INSTANCE
                                && inst.fifo_queue.is_empty()
                            {
                                dispatch_call_to_active_instance(core, inst, call, now);
                                Action::Sent
                            } else {
                                inst.fifo_queue.push_back(call);
                                Action::Queued
                            }
                        }
                        ProxyInstanceStateDto::DirtyDraining => {
                            inst.warming_waiters.push(call);
                            Action::Queued
                        }
                        ProxyInstanceStateDto::Direct => {
                            Action::FailFast(-32000, "invalid state".into())
                        }
                    }
                }
            }
        }
    };

    match action {
        Action::FailFast(code, msg) => {
            send_jsonrpc_err(
                core,
                auth.session_id,
                call_stream_id,
                call_downstream_id,
                code,
                &msg,
            );
        }
        Action::FailServerLocked {
            owner_host,
            owner_pid,
        } => {
            send_server_locked_err(
                core,
                auth.session_id,
                call_stream_id,
                call_downstream_id,
                &auth.server_id,
                &owner_host,
                owner_pid,
            );
        }
        Action::FailSessionDisplaced { reason } => {
            send_session_displaced_err(
                core,
                auth.session_id,
                call_stream_id,
                call_downstream_id,
                &auth.server_id,
                &reason,
            );
        }
        Action::SpawnWake(iid, prior_children) => {
            let core_c = Arc::clone(core);
            let sid = auth.server_id.clone();
            tokio::spawn(async move {
                wake_instance_task(core_c, iid, sid, true, prior_children).await;
            });
        }
        Action::Sent | Action::Queued => {
            if let Some(iid) = active_refresh_iid {
                let core_c = Arc::clone(core);
                let sid = auth.server_id.clone();
                tokio::spawn(async move {
                    let _ = capture_and_persist_manifest(&core_c, iid, &sid, None).await;
                });
            }
        }
    }
}

fn dispatch_call_to_active_instance(
    core: &BrokerCore,
    inst: &mut PoolInstance,
    mut call: QueuedCall,
    now: Instant,
) {
    let up_id = inst.alloc_upstream_id();
    let up_prog_token = if call.progress_token.is_some() {
        let tok = format!("mcpp-{up_id}");
        if let Some(params) = call
            .payload_json
            .get_mut("params")
            .and_then(|p| p.as_object_mut())
        {
            if let Some(meta) = params.get_mut("_meta").and_then(|m| m.as_object_mut()) {
                meta.insert("progressToken".to_string(), Value::String(tok.clone()));
            }
        }
        inst.progress_token_to_up_id.insert(tok.clone(), up_id);
        Some(tok)
    } else {
        None
    };

    if let Some(obj) = call.payload_json.as_object_mut() {
        obj.insert("id".to_string(), Value::Number(up_id.into()));
    }

    let deadline = now + inst.call_timeout;
    let max_deadline = now + core.config.max_progress_timeout;
    let slot = InFlightCall {
        upstream_id: up_id,
        session_id: call.session_id,
        stream_id: call.stream_id,
        downstream_id: call.downstream_id.clone(),
        method: call.method.clone(),
        downstream_progress_token: call.progress_token.clone(),
        upstream_progress_token: up_prog_token.clone(),
        cancelled: false,
        started_at: now,
        deadline,
        max_deadline,
        last_progress_val: None,
        last_progress_total: None,
        last_progress_msg: None,
        had_advancing_progress: false,
    };

    let Some(ref child) = inst.child else {
        if let Some(tok) = up_prog_token {
            inst.progress_token_to_up_id.remove(&tok);
        }
        send_jsonrpc_err(
            core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32000,
            "upstream process missing",
        );
        return;
    };

    if serde_json::to_string(&call.payload_json).is_ok_and(|line| child.stdin_tx.send(line).is_ok())
    {
        inst.in_flight.insert(up_id, slot);
    } else {
        if let Some(tok) = up_prog_token {
            inst.progress_token_to_up_id.remove(&tok);
        }
        send_jsonrpc_err(
            core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32000,
            "failed to write to upstream stdin",
        );
    }
}

async fn wake_instance_task(
    core: Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: String,
    capture_if_needed: bool,
    prior_children: Vec<Arc<UpstreamChildHandle>>,
) {
    for old_child in prior_children {
        old_child.terminate_gracefully().await;
    }

    if core.drain_mode.load(Ordering::Acquire) {
        fail_warming_waiters(&core, instance_id, "Broker is draining for shutdown");
        return;
    }

    let db_path = core.paths.state_db_path.clone();
    let sid_clone = server_id.clone();
    let salt = core.salt;
    let spec_res = tokio::task::spawn_blocking(move || {
        UpstreamLaunchSpec::load_from_state_db(&db_path, &sid_clone, &salt)
    })
    .await;

    let spec = match spec_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            fail_warming_waiters(&core, instance_id, &e);
            return;
        }
        Err(e) => {
            fail_warming_waiters(&core, instance_id, &e.to_string());
            return;
        }
    };

    let (effective_cwd, attached_caps) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let Some(inst) = pool
            .instances
            .values()
            .find(|i| i.instance_id == instance_id)
        else {
            return;
        };
        if inst.state != ProxyInstanceStateDto::Warming {
            return;
        }
        let attached: Vec<Uuid> = inst.attached_sessions.iter().copied().collect();
        let cwd = inst.effective_cwd.clone();
        drop(pool);
        let caps = intersect_client_capabilities(&core, &attached);
        (cwd, caps)
    };

    let (stdout_tx, stdout_rx) = mpsc::unbounded_channel();
    let child_res = spawn_upstream_child(
        &spec,
        effective_cwd.as_deref(),
        &core.epoch,
        &core.epoch_file,
        &core.paths,
        core.config.soft_stdout_limit,
        core.stderr_logger.clone(),
        stdout_tx,
    );

    let child = match child_res {
        Ok(c) => Arc::new(c),
        Err(e) => {
            fail_warming_waiters(&core, instance_id, &e);
            return;
        }
    };

    // Attach child and spawn stdout listener; abort cleanly if waiters were already cancelled.
    let still_warming = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = pool
            .instances
            .values_mut()
            .find(|i| i.instance_id == instance_id)
        {
            if inst.state != ProxyInstanceStateDto::Warming {
                false
            } else {
                inst.child = Some(Arc::clone(&child));
                true
            }
        } else {
            false
        }
    };
    if !still_warming {
        child.terminate_gracefully().await;
        return;
    }

    let core_stdout = Arc::clone(&core);
    tokio::spawn(async move {
        upstream_stdout_loop(core_stdout, instance_id, stdout_rx).await;
    });

    // Perform upstream MCP initialize + notifications/initialized.
    let init_id = alloc_internal_id(&core, instance_id);
    let init_rx = register_internal_waiter(&core, instance_id, init_id);
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": init_id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": attached_caps,
            "clientInfo": { "name": "mcp-pulse-broker", "version": "2.0.0" }
        }
    });
    let _ = child.stdin_tx.send(init_req.to_string());

    let init_resp = match tokio::time::timeout(core.config.wake_timeout, init_rx).await {
        Ok(Ok(v)) => v,
        _ => {
            child.terminate_gracefully().await;
            fail_warming_waiters(&core, instance_id, "upstream initialize timed out");
            return;
        }
    };

    let _ = child
        .stdin_tx
        .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string());

    let init_protocol = init_resp
        .pointer("/result/protocolVersion")
        .and_then(|v| v.as_str())
        .unwrap_or("2025-03-26")
        .to_string();
    let init_caps = init_resp
        .pointer("/result/capabilities")
        .cloned()
        .unwrap_or_else(|| json!({}));

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            inst.cached_protocol_version = Some(init_protocol.clone());
            inst.cached_capabilities = Some(init_caps.clone());
        }
    }

    let cache_exists = core.paths.manifest_cache_path(&server_id).is_file();
    let needs_capture = capture_if_needed && !cache_exists;
    let waiter_needs_refresh = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.instances
            .values()
            .find(|i| i.instance_id == instance_id)
            .is_some_and(|i| {
                i.warming_waiters
                    .iter()
                    .any(|w| w.is_discovery || w.needs_manifest_refresh)
            })
    };
    if needs_capture || waiter_needs_refresh {
        let _ =
            capture_and_persist_manifest(&core, instance_id, &server_id, Some(&init_resp)).await;
    }

    // Transition instance to Active and dispatch waiting calls.
    let mut discovery_replies = Vec::new();
    let mut refresh_manifest =
        load_valid_disk_manifest(&core.paths.manifest_cache_path(&server_id), None);
    let cached_tools_count = refresh_manifest
        .as_ref()
        .and_then(|dm| dm.tools.as_array())
        .and_then(|arr| u32::try_from(arr.len()).ok());
    if refresh_manifest.is_none() {
        refresh_manifest = Some(DiskManifest {
            schema_version: MANIFEST_CACHE_SCHEMA_VERSION,
            server_id: server_id.clone(),
            config_fingerprint: spec.logical_fingerprint.clone(),
            protocol_version: init_resp
                .pointer("/result/protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-03-26")
                .to_string(),
            captured_at: now_epoch_secs(),
            capabilities: init_resp
                .pointer("/result/capabilities")
                .cloned()
                .unwrap_or_else(|| json!({})),
            tools: json!([]),
            prompts: json!([]),
            resources: json!([]),
        });
    }

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            if inst.state == ProxyInstanceStateDto::Warming
                || inst.state == ProxyInstanceStateDto::DirtyDraining
            {
                if inst.state == ProxyInstanceStateDto::Warming {
                    inst.state = ProxyInstanceStateDto::Active;
                }
                inst.warming_started_at = None;
                inst.manifest_cached = core.paths.manifest_cache_path(&server_id).is_file();
                if inst.tools_count.is_none() {
                    inst.tools_count = cached_tools_count;
                }
                let now = Instant::now();
                let now_ms = now_unix_ms();
                let mut touched_op_sessions: HashSet<Uuid> = HashSet::new();
                let waiters = std::mem::take(&mut inst.warming_waiters);
                for w in waiters {
                    if w.is_discovery {
                        if let Some(ref dm) = refresh_manifest {
                            let body = match w.method.as_str() {
                                "initialize" => json!({
                                    "protocolVersion": dm.protocol_version,
                                    "capabilities": dm.capabilities,
                                    "serverInfo": { "name": server_id, "version": "2.0.0" }
                                }),
                                "tools/list" => json!({ "tools": dm.tools }),
                                "resources/list" => json!({ "resources": dm.resources }),
                                "prompts/list" => json!({ "prompts": dm.prompts }),
                                _ => json!({}),
                            };
                            discovery_replies.push((
                                w.session_id,
                                w.stream_id,
                                json!({ "jsonrpc": "2.0", "id": w.downstream_id, "result": body }),
                            ));
                            continue;
                        }
                    }
                    if is_operational_method(&w.method) {
                        touched_op_sessions.insert(w.session_id);
                    }
                    if inst.in_flight.len() < MAX_IN_FLIGHT_PER_INSTANCE
                        && inst.fifo_queue.is_empty()
                    {
                        dispatch_call_to_active_instance(&core, inst, w, now);
                    } else {
                        inst.fifo_queue.push_back(w);
                    }
                }
                if !touched_op_sessions.is_empty() {
                    if let Some(lock) = pool.server_locks.get_mut(&server_id) {
                        if touched_op_sessions.contains(&lock.owner_session_id) {
                            lock.last_activity_at = now;
                            lock.last_activity_unix_ms = now_ms;
                        }
                    }
                }
            }
        }
    }

    for (sess_id, stream_id, val) in discovery_replies {
        core.send_jsonrpc_to_session(sess_id, stream_id, &val);
    }

    // v2.1: Automatically refresh manifest_cache/<server_id>.json on every upstream wake
    // when upstream answers `tools/list` cleanly (non-blocking when cache already existed).
    if capture_if_needed
        && !needs_capture
        && !waiter_needs_refresh
        && init_caps.get("tools").is_some_and(|v| !v.is_null())
    {
        let core_c = Arc::clone(&core);
        let sid_c = server_id.clone();
        let init_c = init_resp.clone();
        tokio::spawn(async move {
            let _ = refresh_manifest_on_wake(&core_c, instance_id, &sid_c, &init_c).await;
        });
    }
}

async fn refresh_manifest_on_wake(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    init_resp: &Value,
) -> Result<(), String> {
    let Some(tools) =
        paginate_upstream_list_checked(core, instance_id, "tools/list", "tools").await
    else {
        return Ok(());
    };
    let protocol_version = init_resp
        .pointer("/result/protocolVersion")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| "2025-03-26".to_string());
    let capabilities = init_resp
        .pointer("/result/capabilities")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let existing = load_valid_disk_manifest(&core.paths.manifest_cache_path(server_id), None);
    let resources = if capabilities.get("resources").is_some_and(|v| !v.is_null()) {
        paginate_upstream_list_checked(core, instance_id, "resources/list", "resources")
            .await
            .unwrap_or_else(|| {
                existing
                    .as_ref()
                    .and_then(|e| e.resources.as_array().cloned())
                    .unwrap_or_default()
            })
    } else {
        Vec::new()
    };
    let prompts = if capabilities.get("prompts").is_some_and(|v| !v.is_null()) {
        paginate_upstream_list_checked(core, instance_id, "prompts/list", "prompts")
            .await
            .unwrap_or_else(|| {
                existing
                    .as_ref()
                    .and_then(|e| e.prompts.as_array().cloned())
                    .unwrap_or_default()
            })
    } else {
        Vec::new()
    };

    persist_captured_manifest(
        core,
        instance_id,
        server_id,
        protocol_version,
        capabilities,
        tools,
        prompts,
        resources,
    );
    Ok(())
}

async fn capture_and_persist_manifest(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    init_resp: Option<&Value>,
) -> Result<(), String> {
    let (cached_proto, cached_caps) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.instances
            .values()
            .find(|i| i.instance_id == instance_id)
            .map(|i| {
                (
                    i.cached_protocol_version.clone(),
                    i.cached_capabilities.clone(),
                )
            })
            .unwrap_or((None, None))
    };

    let protocol_version = init_resp
        .and_then(|v| v.pointer("/result/protocolVersion"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .or(cached_proto)
        .unwrap_or_else(|| "2025-03-26".to_string());
    let capabilities = init_resp
        .and_then(|v| v.pointer("/result/capabilities"))
        .cloned()
        .or(cached_caps)
        .unwrap_or_else(|| json!({}));

    let tools = if capabilities.get("tools").is_some_and(|v| !v.is_null()) {
        paginate_upstream_list_checked(core, instance_id, "tools/list", "tools")
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let resources = if capabilities.get("resources").is_some_and(|v| !v.is_null()) {
        paginate_upstream_list_checked(core, instance_id, "resources/list", "resources")
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let prompts = if capabilities.get("prompts").is_some_and(|v| !v.is_null()) {
        paginate_upstream_list_checked(core, instance_id, "prompts/list", "prompts")
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    persist_captured_manifest(
        core,
        instance_id,
        server_id,
        protocol_version,
        capabilities,
        tools,
        prompts,
        resources,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn persist_captured_manifest(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    protocol_version: String,
    capabilities: Value,
    tools: Vec<Value>,
    prompts: Vec<Value>,
    resources: Vec<Value>,
) {
    let captured_at = now_epoch_secs();
    let config_fp = {
        let db = StateDb::open_readonly(&core.paths.state_db_path).ok();
        db.and_then(|d| d.get_wrapped_server(server_id).ok().flatten())
            .map(|r| r.wrapped_node_sha256)
            .unwrap_or_else(|| "fp".to_string())
    };
    let tools_count = u32::try_from(tools.len()).ok();

    let disk = DiskManifest {
        schema_version: MANIFEST_CACHE_SCHEMA_VERSION,
        server_id: server_id.to_string(),
        config_fingerprint: config_fp.clone(),
        protocol_version: protocol_version.clone(),
        captured_at,
        capabilities: capabilities.clone(),
        tools: Value::Array(tools.clone()),
        prompts: Value::Array(prompts.clone()),
        resources: Value::Array(resources.clone()),
    };
    let _ = write_manifest_atomic(&core.paths.manifest_cache_path(server_id), &disk);

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            inst.manifest_cached = true;
            inst.tools_count = tools_count;
        }
    }

    core.reports.push(BrokerReport::ManifestCaptured {
        server_id: server_id.to_string(),
        config_fingerprint: config_fp,
        protocol_version,
        capabilities_json: serde_json::to_string(&capabilities).unwrap_or_else(|_| "{}".into()),
        tools_json: serde_json::to_string(&tools).unwrap_or_else(|_| "[]".into()),
        prompts_json: serde_json::to_string(&prompts).unwrap_or_else(|_| "[]".into()),
        resources_json: serde_json::to_string(&resources).unwrap_or_else(|_| "[]".into()),
        captured_at: captured_at.max(0) as u64,
    });
}

async fn paginate_upstream_list_checked(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    method: &str,
    array_key: &str,
) -> Option<Vec<Value>> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    let mut got_response = false;

    for _ in 0..32 {
        let req_id = try_alloc_internal_id(core, instance_id)?;
        let rx = register_internal_waiter(core, instance_id, req_id);
        let params = match cursor {
            Some(ref c) => json!({ "cursor": c }),
            None => json!({}),
        };
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params
        });
        let sent = send_to_instance_stdin(core, instance_id, &req);
        if !sent {
            return None;
        }
        let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_secs(5), rx).await else {
            return if got_response { Some(items) } else { None };
        };
        if resp.get("error").is_some() {
            return if got_response { Some(items) } else { None };
        }
        got_response = true;
        if let Some(arr) = resp
            .pointer(&format!("/result/{array_key}"))
            .and_then(|v| v.as_array())
        {
            items.extend(arr.iter().cloned());
        }
        match resp
            .pointer("/result/nextCursor")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }
    if got_response {
        Some(items)
    } else {
        None
    }
}

fn try_alloc_internal_id(core: &BrokerCore, instance_id: Uuid) -> Option<u64> {
    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
    find_instance_mut(&mut pool, instance_id).map(|i| i.alloc_upstream_id())
}

fn alloc_internal_id(core: &BrokerCore, instance_id: Uuid) -> u64 {
    try_alloc_internal_id(core, instance_id).unwrap_or(1)
}

fn register_internal_waiter(
    core: &BrokerCore,
    instance_id: Uuid,
    req_id: u64,
) -> oneshot::Receiver<Value> {
    let (tx, rx) = oneshot::channel();
    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
        inst.internal_waiters.insert(req_id, tx);
    }
    rx
}

fn send_to_instance_stdin(core: &BrokerCore, instance_id: Uuid, val: &Value) -> bool {
    let tx = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        find_instance_mut(&mut pool, instance_id)
            .and_then(|i| i.child.as_ref().map(|c| c.stdin_tx.clone()))
    };
    if let Some(tx) = tx {
        if let Ok(line) = serde_json::to_string(val) {
            return tx.send(line).is_ok();
        }
    }
    false
}

fn find_instance_mut(pool: &mut PoolState, instance_id: Uuid) -> Option<&mut PoolInstance> {
    pool.instances
        .values_mut()
        .find(|i| i.instance_id == instance_id)
        .or_else(|| pool.draining.get_mut(&instance_id))
}

async fn upstream_stdout_loop(
    core: Arc<BrokerCore>,
    instance_id: Uuid,
    mut stdout_rx: mpsc::UnboundedReceiver<UpstreamStdoutEvent>,
) {
    while let Some(ev) = stdout_rx.recv().await {
        match ev {
            UpstreamStdoutEvent::Json(msg) => {
                handle_upstream_json(&core, instance_id, msg).await;
            }
            UpstreamStdoutEvent::LineTooLarge(len) => {
                tracing::warn!(instance = %instance_id, bytes = len, "upstream stdout line exceeded hard limit");
                handle_upstream_unexpected_exit(
                    &core,
                    instance_id,
                    "upstream stdout line too large",
                )
                .await;
                break;
            }
            UpstreamStdoutEvent::Eof => {
                handle_upstream_unexpected_exit(&core, instance_id, "upstream exited unexpectedly")
                    .await;
                break;
            }
        }
    }
}

async fn handle_upstream_json(core: &Arc<BrokerCore>, instance_id: Uuid, mut msg: Value) {
    // 1. Check if response matches an internal broker handshake/manifest capture waiter.
    if msg.get("method").is_none() {
        if let Some(id_u64) = msg.get("id").and_then(|v| v.as_u64()) {
            let waiter = {
                let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                find_instance_mut(&mut pool, instance_id)
                    .and_then(|i| i.internal_waiters.remove(&id_u64))
            };
            if let Some(tx) = waiter {
                let _ = tx.send(msg);
                return;
            }
        }
    }

    let id = msg.get("id").cloned().filter(|v| !v.is_null());
    let method = msg.get("method").and_then(|v| v.as_str()).map(String::from);

    match (id, method) {
        // Response to an in-flight client RPC
        (Some(resp_id), None) => {
            let up_id = match resp_id.as_u64() {
                Some(n) => n,
                None => return,
            };
            let mut reply: Option<(Uuid, u32, Value)> = None;
            let mut terminate_drained_child = None;

            {
                let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                let mut lock_activity_update: Option<(String, HashSet<Uuid>)> = None;
                let now = Instant::now();
                let now_ms = now_unix_ms();

                if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
                    inst.last_rpc_activity = now;
                    inst.idle_since = None;
                    let mut op_sessions = HashSet::new();

                    if let Some(slot) = inst.in_flight.remove(&up_id) {
                        if is_operational_method(&slot.method) {
                            op_sessions.insert(slot.session_id);
                        }
                        if let Some(tok) = slot.upstream_progress_token {
                            inst.progress_token_to_up_id.remove(&tok);
                        }
                        if !slot.cancelled {
                            if let Some(obj) = msg.as_object_mut() {
                                obj.insert("id".to_string(), slot.downstream_id);
                            }
                            reply = Some((slot.session_id, slot.stream_id, msg));
                        }
                    }

                    // Pump next FIFO call if active and not draining.
                    if inst.state == ProxyInstanceStateDto::Active && !inst.dirty_draining {
                        while inst.in_flight.len() < MAX_IN_FLIGHT_PER_INSTANCE {
                            let Some(next_call) = inst.fifo_queue.pop_front() else {
                                break;
                            };
                            if is_operational_method(&next_call.method) {
                                op_sessions.insert(next_call.session_id);
                            }
                            dispatch_call_to_active_instance(core, inst, next_call, now);
                        }
                    } else if inst.dirty_draining && inst.in_flight.is_empty() {
                        terminate_drained_child = inst.child.take();
                    }

                    if !op_sessions.is_empty() {
                        lock_activity_update = Some((inst.server_id.clone(), op_sessions));
                    }
                }
                if let Some((sid, op_sessions)) = lock_activity_update {
                    if let Some(lock) = pool.server_locks.get_mut(&sid) {
                        if op_sessions.contains(&lock.owner_session_id) {
                            lock.last_activity_at = now;
                            lock.last_activity_unix_ms = now_ms;
                        }
                    }
                }
                if terminate_drained_child.is_some() {
                    pool.draining.remove(&instance_id);
                }
            }

            if let Some((sid, stid, val)) = reply {
                core.send_jsonrpc_to_session(sid, stid, &val);
            }
            if let Some(child) = terminate_drained_child {
                tokio::spawn(async move {
                    child.terminate_gracefully().await;
                });
            }
        }
        // Server-initiated notification
        (None, Some(m)) => {
            if m == "notifications/progress" {
                let mut target: Option<(Uuid, u32, Value)> = None;
                {
                    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                    let now = Instant::now();
                    let now_ms = now_unix_ms();
                    let mut progress_lock_session: Option<(String, Option<Uuid>)> = None;

                    if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
                        inst.last_rpc_activity = now;
                        let mut matched_session = None;
                        if let Some(tok) = msg
                            .pointer("/params/progressToken")
                            .and_then(|v| v.as_str())
                            .map(String::from)
                        {
                            if let Some(&up_id) = inst.progress_token_to_up_id.get(&tok) {
                                if let Some(slot) = inst.in_flight.get_mut(&up_id) {
                                    matched_session = Some(slot.session_id);
                                    let p_val =
                                        msg.pointer("/params/progress").and_then(|v| v.as_f64());
                                    let p_total =
                                        msg.pointer("/params/total").and_then(|v| v.as_f64());
                                    let p_msg = msg
                                        .pointer("/params/message")
                                        .and_then(|v| v.as_str())
                                        .map(String::from);

                                    let advanced = match (p_val, slot.last_progress_val) {
                                        (Some(new_v), Some(old_v)) => new_v > old_v,
                                        (Some(_), None) => true,
                                        _ => false,
                                    } || (p_total.is_some()
                                        && p_total != slot.last_progress_total)
                                        || (p_msg.is_some() && p_msg != slot.last_progress_msg);

                                    if advanced {
                                        slot.last_progress_val = p_val.or(slot.last_progress_val);
                                        slot.last_progress_total =
                                            p_total.or(slot.last_progress_total);
                                        slot.last_progress_msg =
                                            p_msg.or_else(|| slot.last_progress_msg.clone());
                                        slot.had_advancing_progress = true;
                                        // RH3: strictly advancing progress extends deadline up to 600s!
                                        slot.deadline = (slot.deadline
                                            + core.config.progress_extend_step)
                                            .min(slot.max_deadline);
                                    }

                                    if let Some(orig_tok) = slot.downstream_progress_token.clone() {
                                        if let Some(params) =
                                            msg.get_mut("params").and_then(|v| v.as_object_mut())
                                        {
                                            params.insert("progressToken".to_string(), orig_tok);
                                        }
                                        if !slot.cancelled {
                                            target = Some((slot.session_id, slot.stream_id, msg));
                                        }
                                    }
                                }
                            }
                        }
                        if matched_session.is_some()
                            || inst
                                .in_flight
                                .values()
                                .any(|s| is_operational_method(&s.method))
                        {
                            progress_lock_session = Some((inst.server_id.clone(), matched_session));
                        }
                    }

                    if let Some((sid, maybe_sess)) = progress_lock_session {
                        if let Some(lock) = pool.server_locks.get_mut(&sid) {
                            if maybe_sess.is_none_or(|sess| lock.owner_session_id == sess) {
                                lock.last_activity_at = now;
                                lock.last_activity_unix_ms = now_ms;
                            }
                        }
                    }
                }
                if let Some((sid, stid, val)) = target {
                    core.send_jsonrpc_to_session(sid, stid, &val);
                }
                return;
            }

            let attached: Vec<Uuid> = {
                let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
                    inst.last_server_notification = Instant::now();
                    inst.attached_sessions.iter().copied().collect()
                } else {
                    Vec::new()
                }
            };
            for sid in attached {
                core.send_jsonrpc_to_session(sid, 0, &msg);
            }
        }
        // Server-initiated request (`ping`, `sampling/createMessage`, `elicitation/create`, `roots/list`)
        (Some(up_req_id), Some(m)) => {
            if m == "ping" {
                let pong = json!({ "jsonrpc": "2.0", "id": up_req_id, "result": {} });
                send_to_instance_stdin(core, instance_id, &pong);
                return;
            }

            if matches!(
                m.as_str(),
                "sampling/createMessage" | "elicitation/create" | "roots/list"
            ) {
                route_upstream_request_to_client(core, instance_id, up_req_id, &m, msg).await;
            } else {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": up_req_id,
                    "error": { "code": -32601, "message": format!("Unsupported upstream request '{m}'") }
                });
                send_to_instance_stdin(core, instance_id, &err);
            }
        }
        (None, None) => {}
    }
}

async fn route_upstream_request_to_client(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    up_req_id: Value,
    method: &str,
    mut msg: Value,
) {
    // RM4: Log metadata ONLY, NEVER sampling/elicitation bodies!
    tracing::debug!(instance = %instance_id, method = method, "routing upstream request");

    let (server_id, share_mode, attached, active_sessions): (
        String,
        ShareMode,
        Vec<Uuid>,
        Vec<Uuid>,
    ) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let Some(inst) = pool
            .instances
            .values()
            .find(|i| i.instance_id == instance_id)
            .or_else(|| pool.draining.get(&instance_id))
        else {
            return;
        };
        let active_call_sessions: HashSet<Uuid> =
            inst.in_flight.values().map(|c| c.session_id).collect();
        (
            inst.server_id.clone(),
            inst.share_mode,
            inst.attached_sessions.iter().copied().collect(),
            active_call_sessions.into_iter().collect(),
        )
    };

    // Check roots/list divergence across shared clients.
    if method == "roots/list" && share_mode == ShareMode::SharedGlobal && attached.len() > 1 {
        let distinct_cwds: HashSet<String> = {
            let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
            attached
                .iter()
                .filter_map(|sid| sessions.get(sid).map(|s| s.info.kernel_cwd.clone()))
                .collect()
        };
        if distinct_cwds.len() > 1 {
            // Return empty roots, mark server for auto de-share, and emit DeShareNotice!
            {
                let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                pool.de_shared_servers.insert(server_id.clone());
                if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
                    inst.de_shared = true;
                }
            }
            core.reports.push(BrokerReport::DeShareNotice {
                server_id,
                reason: "roots/list diverged across shared clients".to_string(),
            });
            let empty_roots = json!({
                "jsonrpc": "2.0",
                "id": up_req_id,
                "result": { "roots": [] }
            });
            send_to_instance_stdin(core, instance_id, &empty_roots);
            return;
        }
    }

    let target_session = if active_sessions.len() == 1 {
        Some(active_sessions[0])
    } else if attached.len() == 1 {
        Some(attached[0])
    } else {
        None
    };

    let Some(target_sid) = target_session else {
        let err = json!({
            "jsonrpc": "2.0",
            "id": up_req_id,
            "error": { "code": -32601, "message": "ambiguous or missing client session for capability request" }
        });
        send_to_instance_stdin(core, instance_id, &err);
        return;
    };

    let has_capability = {
        let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.get(&target_sid).is_some_and(|s| match method {
            "sampling/createMessage" => s
                .info
                .capabilities
                .get("sampling")
                .is_some_and(|v| !v.is_null()),
            "elicitation/create" => s
                .info
                .capabilities
                .get("elicitation")
                .is_some_and(|v| !v.is_null()),
            "roots/list" => s
                .info
                .capabilities
                .get("roots")
                .is_some_and(|v| !v.is_null()),
            _ => false,
        })
    };

    if !has_capability {
        let err = json!({
            "jsonrpc": "2.0",
            "id": up_req_id,
            "error": { "code": -32601, "message": format!("client lacks capability for {method}") }
        });
        send_to_instance_stdin(core, instance_id, &err);
        return;
    }

    let broker_req_id = alloc_internal_id(core, instance_id);
    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            inst.pending_upstream_reqs.insert(
                broker_req_id,
                PendingUpstreamRequest {
                    upstream_id: up_req_id,
                    session_id: target_sid,
                    method: method.to_string(),
                },
            );
        }
    }
    if let Some(obj) = msg.as_object_mut() {
        obj.insert("id".to_string(), Value::Number(broker_req_id.into()));
    }
    core.send_jsonrpc_to_session(target_sid, 0, &msg);
}

fn handle_client_response_to_upstream(
    core: &Arc<BrokerCore>,
    session_id: Uuid,
    resp_id: Value,
    mut msg: Value,
) {
    let Some(broker_req_id) = resp_id.as_u64() else {
        return;
    };
    let mut forward: Option<(Uuid, Value)> = None;
    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let PoolState {
            instances,
            draining,
            ..
        } = &mut *pool;
        for inst in instances.values_mut().chain(draining.values_mut()) {
            if let Some(pending) = inst.pending_upstream_reqs.get(&broker_req_id) {
                if pending.session_id == session_id {
                    let pending = inst.pending_upstream_reqs.remove(&broker_req_id).unwrap();
                    tracing::debug!(method = %pending.method, "forwarding client capability response upstream");
                    if let Some(obj) = msg.as_object_mut() {
                        obj.insert("id".to_string(), pending.upstream_id);
                    }
                    forward = Some((inst.instance_id, msg));
                    break;
                }
            }
        }
    }
    if let Some((iid, val)) = forward {
        send_to_instance_stdin(core, iid, &val);
    }
}

async fn handle_client_cancel(core: &Arc<BrokerCore>, session_id: Uuid, msg: &Value) {
    let Some(target_id) = msg
        .pointer("/params/requestId")
        .or_else(|| msg.pointer("/params/id"))
        .cloned()
    else {
        return;
    };

    let mut cancelled_replies = Vec::new();
    let mut forward_cancels = Vec::new();
    let mut kill_boot_children = Vec::new();

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let PoolState {
            instances,
            draining,
            ..
        } = &mut *pool;
        for inst in instances.values_mut().chain(draining.values_mut()) {
            // 1. Check FIFO queue -> cancel immediately without waking!
            if let Some(pos) = inst
                .fifo_queue
                .iter()
                .position(|q| q.session_id == session_id && q.downstream_id == target_id)
            {
                let removed = inst.fifo_queue.remove(pos).unwrap();
                cancelled_replies.push((
                    removed.session_id,
                    removed.stream_id,
                    removed.downstream_id,
                ));
                continue;
            }

            // 2. Check warming waiters -> if only 1 waiter, cancel & kill boot!
            if let Some(pos) = inst
                .warming_waiters
                .iter()
                .position(|w| w.session_id == session_id && w.downstream_id == target_id)
            {
                let removed = inst.warming_waiters.remove(pos);
                cancelled_replies.push((
                    removed.session_id,
                    removed.stream_id,
                    removed.downstream_id,
                ));
                if inst.warming_waiters.is_empty() && inst.state == ProxyInstanceStateDto::Warming {
                    inst.state = ProxyInstanceStateDto::Sleeping;
                    inst.warming_started_at = None;
                    if let Some(child) = inst.child.take() {
                        kill_boot_children.push(child);
                    }
                }
                continue;
            }

            // 3. Check in-flight -> mark slot cancelled = true & forward notifications/cancelled!
            for slot in inst.in_flight.values_mut() {
                if slot.session_id == session_id
                    && slot.downstream_id == target_id
                    && !slot.cancelled
                {
                    slot.cancelled = true;
                    cancelled_replies.push((
                        slot.session_id,
                        slot.stream_id,
                        slot.downstream_id.clone(),
                    ));
                    if let Some(ref child) = inst.child {
                        forward_cancels.push((child.stdin_tx.clone(), slot.upstream_id));
                    }
                    break;
                }
            }
        }
    }

    for (sid, stid, did) in cancelled_replies {
        send_jsonrpc_err(core, sid, stid, did, -32800, "Request cancelled");
    }
    for (tx, up_id) in forward_cancels {
        let fwd = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": up_id, "reason": "cancelled by client" }
        });
        let _ = tx.send(fwd.to_string());
    }
    for child in kill_boot_children {
        tokio::spawn(async move {
            child.terminate_gracefully().await;
        });
    }
}

fn forward_client_notification_if_awake(core: &BrokerCore, auth: &AuthSession, msg: &Value) {
    let is_progress = msg.get("method").and_then(|v| v.as_str()) == Some("notifications/progress");
    let tx = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if is_progress {
            if let Some(lock) = pool.server_locks.get_mut(&auth.server_id) {
                if lock.owner_session_id == auth.session_id {
                    lock.last_activity_at = Instant::now();
                    lock.last_activity_unix_ms = now_unix_ms();
                }
            }
        }
        pool.instances
            .iter()
            .find(|(k, i)| {
                pool_key_server_id(k) == auth.server_id
                    && i.state == ProxyInstanceStateDto::Active
                    && i.attached_sessions.contains(&auth.session_id)
            })
            .and_then(|(_, i)| i.child.as_ref().map(|c| c.stdin_tx.clone()))
    };
    if let Some(tx) = tx {
        if let Ok(line) = serde_json::to_string(msg) {
            let _ = tx.send(line);
        }
    }
}

async fn handle_upstream_unexpected_exit(core: &Arc<BrokerCore>, instance_id: Uuid, reason: &str) {
    let mut fail_calls = Vec::new();
    let mut breaker_report = None;

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            // If child was intentionally cleared (sleep / dirty-drain finish), skip crash accounting.
            let was_deliberate = inst.child.is_none()
                || inst.state == ProxyInstanceStateDto::Sleeping
                || inst.dirty_draining;
            inst.child = None;
            inst.rusage_prev.clear();

            for (_, w) in inst.internal_waiters.drain() {
                drop(w);
            }
            for (_, slot) in inst.in_flight.drain() {
                if !slot.cancelled {
                    fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                }
            }
            for q in inst.fifo_queue.drain(..) {
                fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
            }
            for w in inst.warming_waiters.drain(..) {
                fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
            }
            inst.progress_token_to_up_id.clear();

            if was_deliberate {
                if !inst.dirty_draining {
                    inst.state = ProxyInstanceStateDto::Sleeping;
                }
            } else {
                let now = Instant::now();
                inst.crash_times
                    .retain(|t| now.duration_since(*t) <= Duration::from_secs(60));
                inst.crash_times.push_back(now);
                if inst.crash_times.len() >= 3 {
                    inst.state = ProxyInstanceStateDto::Unhealthy;
                    inst.unhealthy_until = Some(now + core.config.circuit_breaker_cooldown);
                    inst.unhealthy_reason = Some(format!("3 upstream crashes in 60s ({reason})"));
                    breaker_report = Some(BrokerReport::ServerUnhealthy {
                        server_id: inst.server_id.clone(),
                        crash_count: inst.crash_times.len() as u32,
                        retry_after_secs: core.config.circuit_breaker_cooldown.as_secs(),
                    });
                } else {
                    inst.state = ProxyInstanceStateDto::Sleeping;
                }
            }
        }
        pool.draining.remove(&instance_id);
    }

    if let Some(rep) = breaker_report {
        core.reports.push(rep);
    }
    for (sid, stid, did) in fail_calls {
        send_jsonrpc_err(core, sid, stid, did, -32000, reason);
    }
}

fn fail_warming_waiters(core: &BrokerCore, instance_id: Uuid, msg: &str) {
    let waiters = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let Some(inst) = find_instance_mut(&mut pool, instance_id) else {
            return;
        };
        inst.state = ProxyInstanceStateDto::Sleeping;
        inst.warming_started_at = None;
        std::mem::take(&mut inst.warming_waiters)
    };
    for w in waiters {
        send_jsonrpc_err(
            core,
            w.session_id,
            w.stream_id,
            w.downstream_id,
            -32000,
            msg,
        );
    }
}

async fn drain_dirty_instance(core: Arc<BrokerCore>, instance_id: Uuid) {
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        tick.tick().await;
        let action = {
            let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
            let Some(inst) = pool.draining.get_mut(&instance_id) else {
                return;
            };
            if inst.in_flight.is_empty() && inst.warming_waiters.is_empty() {
                let child = inst.child.take();
                pool.draining.remove(&instance_id);
                Some(child)
            } else if let Some(marked_at) = inst.dirty_marked_at {
                // VF3: Wait up to 30s for normal calls, or 600s if any call has active monotonic progress!
                let any_progress = inst.in_flight.values().any(|c| c.had_advancing_progress);
                let limit = if any_progress {
                    core.config.max_progress_timeout
                } else {
                    core.config.dirty_drain_normal_timeout
                };
                if marked_at.elapsed() >= limit {
                    let child = inst.child.take();
                    pool.draining.remove(&instance_id);
                    Some(child)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(maybe_child) = action {
            if let Some(child) = maybe_child {
                child.terminate_gracefully().await;
            }
            return;
        }
    }
}

pub async fn run_idle_and_timeout_loop(core: Arc<BrokerCore>) {
    let mut shutdown_rx = core.shutdown_tx.subscribe();
    let mut idle_tick = tokio::time::interval(core.config.idle_check_interval);
    let mut fast_tick = tokio::time::interval(Duration::from_millis(200));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = idle_tick.tick() => {
                let mut to_sleep = Vec::new();
                {
                    let now = Instant::now();
                    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                    let mut slept_servers = Vec::new();
                    for inst in pool.instances.values_mut() {
                        if let Some(ref child) = inst.child {
                            if let Some(bytes) = mcp_pulse_core::macos::proc_collect::read_process_footprint_bytes(child.pid) {
                                let mb = bytes.saturating_add(524_288) / 1_048_576;
                                inst.last_phys_footprint_mb = mb;
                                inst.peak_saved_mb = inst.peak_saved_mb.max(mb);
                            }
                        }
                        if inst.is_idle_ready_4_signals(now) {
                            inst.state = ProxyInstanceStateDto::Sleeping;
                            inst.rusage_prev.clear();
                            inst.idle_since = None;
                            if let Some(child) = inst.child.take() {
                                to_sleep.push(child);
                            }
                            slept_servers.push(inst.server_id.clone());
                        }
                    }
                    for sid in slept_servers {
                        let still_active_or_busy = pool.instances.values().any(|i| {
                            i.server_id == sid
                                && (i.state != ProxyInstanceStateDto::Sleeping
                                    || !i.in_flight.is_empty()
                                    || !i.warming_waiters.is_empty()
                                    || !i.fifo_queue.is_empty())
                        }) || pool
                            .draining
                            .values()
                            .any(|i| i.server_id == sid && !i.in_flight.is_empty());
                        if !still_active_or_busy {
                            pool.server_locks.remove(&sid);
                        }
                    }
                }
                for child in to_sleep {
                    tokio::spawn(async move {
                        child.terminate_gracefully().await;
                    });
                }
            }
            _ = fast_tick.tick() => {
                let mut progress_msgs = Vec::new();
                let mut timeout_replies = Vec::new();
                let mut forward_cancels = Vec::new();
                {
                    let now = Instant::now();
                    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                    let PoolState { instances, draining, .. } = &mut *pool;
                    for inst in instances.values_mut().chain(draining.values_mut()) {
                        // 1. Cold-wake 5s progress (ONLY for requests with _meta.progressToken) & 30s wake timeout
                        if inst.state == ProxyInstanceStateDto::Warming {
                            let timed_out_wake = inst
                                .warming_started_at
                                .is_some_and(|t| now.duration_since(t) >= core.config.wake_timeout);
                            if timed_out_wake {
                                // 30s wake timeout returns retryable error while keeping upstream warming in background!
                                for w in inst.warming_waiters.drain(..) {
                                    timeout_replies.push((
                                        w.session_id,
                                        w.stream_id,
                                        w.downstream_id,
                                        "MCP server warming in background; please retry shortly",
                                    ));
                                }
                            } else {
                                for w in &mut inst.warming_waiters {
                                    if let Some(ref tok) = w.progress_token {
                                        if now.duration_since(w.last_wake_progress_at)
                                            >= Duration::from_secs(5)
                                        {
                                            w.last_wake_progress_at = now;
                                            w.wake_progress_step += 1;
                                            progress_msgs.push((
                                                w.session_id,
                                                w.stream_id,
                                                json!({
                                                    "jsonrpc": "2.0",
                                                    "method": "notifications/progress",
                                                    "params": {
                                                        "progressToken": tok,
                                                        "progress": w.wake_progress_step,
                                                        "message": "Waking MCP server..."
                                                    }
                                                }),
                                            ));
                                        }
                                    }
                                }
                            }
                        }

                        // 2. In-flight call deadline timeouts (120s base, extended up to 600s on RH3 progress)
                        let expired_ids: Vec<u64> = inst
                            .in_flight
                            .iter()
                            .filter(|(_, c)| now >= c.deadline)
                            .map(|(&id, _)| id)
                            .collect();
                        for up_id in expired_ids {
                            if let Some(slot) = inst.in_flight.remove(&up_id) {
                                if let Some(tok) = slot.upstream_progress_token {
                                    inst.progress_token_to_up_id.remove(&tok);
                                }
                                if !slot.cancelled {
                                    timeout_replies.push((
                                        slot.session_id,
                                        slot.stream_id,
                                        slot.downstream_id,
                                        "MCP call timed out",
                                    ));
                                }
                                if let Some(ref child) = inst.child {
                                    forward_cancels.push((child.stdin_tx.clone(), up_id));
                                }
                            }
                        }
                    }
                }

                for (sid, stid, val) in progress_msgs {
                    core.send_jsonrpc_to_session(sid, stid, &val);
                }
                for (sid, stid, did, msg) in timeout_replies {
                    send_jsonrpc_err(&core, sid, stid, did, -32001, msg);
                }
                for (tx, up_id) in forward_cancels {
                    let _ = tx.send(
                        json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": { "requestId": up_id, "reason": "timeout" }
                        })
                        .to_string(),
                    );
                }
            }
        }
    }
}

fn intersect_client_capabilities(core: &BrokerCore, session_ids: &[Uuid]) -> Value {
    let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
    let mut caps = serde_json::Map::new();
    let mut all_have_roots = !session_ids.is_empty();
    let mut all_have_sampling = !session_ids.is_empty();
    let mut all_have_elicitation = !session_ids.is_empty();

    for sid in session_ids {
        if let Some(s) = sessions.get(sid) {
            if s.info.capabilities.get("roots").is_none_or(|v| v.is_null()) {
                all_have_roots = false;
            }
            if s.info
                .capabilities
                .get("sampling")
                .is_none_or(|v| v.is_null())
            {
                all_have_sampling = false;
            }
            if s.info
                .capabilities
                .get("elicitation")
                .is_none_or(|v| v.is_null())
            {
                all_have_elicitation = false;
            }
        }
    }
    if all_have_roots {
        caps.insert("roots".to_string(), json!({}));
    }
    if all_have_sampling {
        caps.insert("sampling".to_string(), json!({}));
    }
    if all_have_elicitation {
        caps.insert("elicitation".to_string(), json!({}));
    }
    Value::Object(caps)
}

fn send_jsonrpc_err(
    core: &BrokerCore,
    session_id: Uuid,
    stream_id: u32,
    id: Value,
    code: i64,
    message: &str,
) {
    core.send_jsonrpc_to_session(
        session_id,
        stream_id,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    );
}

fn send_server_locked_err(
    core: &BrokerCore,
    session_id: Uuid,
    stream_id: u32,
    id: Value,
    server_id: &str,
    owner_host: &str,
    owner_pid: u32,
) {
    core.send_jsonrpc_to_session(
        session_id,
        stream_id,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32001,
                "message": "Server is currently locked by another AI client",
                "data": {
                    "code": "ERR_SERVER_IN_USE",
                    "server_id": server_id,
                    "owner_host": owner_host,
                    "owner_pid": owner_pid,
                    "retry_hint": "Wait until the active session is idle for 60s, or click Release Lock in MCP Pulse."
                }
            }
        }),
    );
}

fn send_session_displaced_err(
    core: &BrokerCore,
    session_id: Uuid,
    stream_id: u32,
    id: Value,
    server_id: &str,
    reason: &str,
) {
    core.send_jsonrpc_to_session(
        session_id,
        stream_id,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32002,
                "message": "Your session lock was released or transferred",
                "data": {
                    "code": "ERR_SESSION_DISPLACED",
                    "server_id": server_id,
                    "reason": reason,
                    "retry_hint": "Retry this call to re-acquire exclusive access."
                }
            }
        }),
    );
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
