pub mod actor;
pub mod broker_supervisor;
pub mod engine_v2_3;
pub mod logging;
pub mod ports_manager;
pub mod reaper;
pub mod remote_probe;
pub mod server;
pub mod startup;
pub mod watcher;

use std::fs;
use std::future::Future;
use std::path::PathBuf;

use mcp_pulse_core::paths::AppPaths;
use tokio::sync::oneshot;

use actor::{spawn_actor, ActorInit, InternalMsg};
pub use actor::{ActorHandle, ActorReply, ControlEnvelope, DaemonConfig, PeerContext};
use broker_supervisor::{spawn_broker_supervisor, BrokerSupervisorHandle};
use logging::init_daemon_logging;
use server::run_accept_loop;
use startup::{acquire_and_bind, DaemonStartupError};
use watcher::{spawn_config_watcher, RecentWrites};

pub struct TestDaemonHandle {
    pub socket_path: PathBuf,
    pub paths: AppPaths,
    control_tx: tokio::sync::mpsc::Sender<ControlEnvelope>,
    internal_tx: tokio::sync::mpsc::UnboundedSender<InternalMsg>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl TestDaemonHandle {
    pub async fn is_auto_idle_paused(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        let _ = self.internal_tx.send(InternalMsg::QueryAutoIdlePaused(tx));
        rx.await.unwrap_or(true)
    }

    #[doc(hidden)]
    pub async fn send_control_as_peer(
        &self,
        peer: PeerContext,
        idempotency_key: Option<&str>,
        command: mcp_pulse_ipc::protocol::Command,
    ) -> mcp_pulse_ipc::protocol::ResponseEnvelope {
        let req_id = uuid::Uuid::new_v4();
        let (tx, rx) = oneshot::channel();
        let env = ControlEnvelope {
            request: mcp_pulse_ipc::protocol::RequestEnvelope {
                request_id: req_id,
                idempotency_key: idempotency_key.map(String::from),
                command,
            },
            peer,
            reap_reason: None,
            reply_tx: Some(tx),
        };
        self.control_tx.send(env).await.expect("send control");
        match rx.await.expect("control reply") {
            ActorReply::Immediate(resp) => resp,
            ActorReply::Coalesced {
                request_id,
                rx: mut brx,
            } => {
                let payload = brx.recv().await.expect("coalesced payload");
                mcp_pulse_ipc::protocol::ResponseEnvelope {
                    request_id,
                    replayed: true,
                    payload,
                }
            }
        }
    }

    #[doc(hidden)]
    pub async fn register_ui_peer(&self, pid: u32, start_abstime: u64, connected: bool) {
        let msg = if connected {
            InternalMsg::UiPeerRegistered { pid, start_abstime }
        } else {
            InternalMsg::UiPeerUnregistered { pid, start_abstime }
        };
        let _ = self.internal_tx.send(msg);
    }

    #[doc(hidden)]
    pub fn send_control_blocking(
        &self,
        peer: PeerContext,
        idempotency_key: Option<&str>,
        command: mcp_pulse_ipc::protocol::Command,
    ) -> mcp_pulse_ipc::protocol::ResponseEnvelope {
        let control_tx = self.control_tx.clone();
        let idem = idempotency_key.map(String::from);
        std::thread::spawn(move || {
            let req_id = uuid::Uuid::new_v4();
            let (tx, rx) = oneshot::channel();
            let env = ControlEnvelope {
                request: mcp_pulse_ipc::protocol::RequestEnvelope {
                    request_id: req_id,
                    idempotency_key: idem,
                    command,
                },
                peer,
                reap_reason: None,
                reply_tx: Some(tx),
            };
            control_tx
                .blocking_send(env)
                .expect("blocking send control");
            match rx.blocking_recv().expect("blocking control reply") {
                ActorReply::Immediate(resp) => resp,
                ActorReply::Coalesced {
                    request_id,
                    rx: mut brx,
                } => {
                    let payload = brx.blocking_recv().expect("blocking coalesced payload");
                    mcp_pulse_ipc::protocol::ResponseEnvelope {
                        request_id,
                        replayed: true,
                        payload,
                    }
                }
            }
        })
        .join()
        .expect("send_control_blocking thread")
    }

    #[doc(hidden)]
    pub async fn send_broker_status_for_test(&self, alive: bool, pid: Option<u32>) {
        self.internal_tx
            .send(InternalMsg::BrokerStatsUpdated {
                alive,
                pid,
                stats: None,
            })
            .expect("actor internal channel closed before send_broker_status_for_test");
        let (tx, rx) = oneshot::channel();
        self.internal_tx
            .send(InternalMsg::QueryAutoIdlePaused(tx))
            .expect("actor internal channel closed before send_broker_status_for_test barrier");
        let _ = rx
            .await
            .expect("actor dropped barrier reply in send_broker_status_for_test");
    }

    #[doc(hidden)]
    pub async fn attach_broker_supervisor_for_test(&self, sup: BrokerSupervisorHandle) {
        self.internal_tx
            .send(InternalMsg::AttachBrokerSupervisor(sup))
            .expect("actor internal channel closed before attach_broker_supervisor_for_test");
        let (tx, rx) = oneshot::channel();
        self.internal_tx
            .send(InternalMsg::QueryAutoIdlePaused(tx))
            .expect(
                "actor internal channel closed before attach_broker_supervisor_for_test barrier",
            );
        let _ = rx
            .await
            .expect("actor dropped barrier reply in attach_broker_supervisor_for_test");
    }

    #[doc(hidden)]
    pub async fn send_broker_report_for_test(
        &self,
        report: mcp_pulse_ipc::broker_protocol::BrokerReport,
    ) {
        self.internal_tx
            .send(InternalMsg::BrokerReportReceived(report))
            .expect("actor internal channel closed before send_broker_report_for_test");
        let (tx, rx) = oneshot::channel();
        self.internal_tx
            .send(InternalMsg::QueryAutoIdlePaused(tx))
            .expect("actor internal channel closed before send_broker_report_for_test barrier");
        let _ = rx
            .await
            .expect("actor dropped barrier reply in send_broker_report_for_test");
    }

    #[doc(hidden)]
    pub fn send_broker_status_blocking(&self, alive: bool, pid: Option<u32>) {
        let internal_tx = self.internal_tx.clone();
        std::thread::spawn(move || {
            let _ = internal_tx.send(InternalMsg::BrokerStatsUpdated {
                alive,
                pid,
                stats: None,
            });
            let (tx, rx) = oneshot::channel();
            let _ = internal_tx.send(InternalMsg::QueryAutoIdlePaused(tx));
            let _ = rx.blocking_recv();
        })
        .join()
        .expect("send_broker_status_blocking thread");
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

pub async fn run_daemon(
    config: DaemonConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), DaemonStartupError> {
    let runtime = acquire_and_bind(&config.home)?;
    let _ = init_daemon_logging(&runtime.paths.logs_dir);
    let socket_path = runtime.paths.socket_path.clone();

    let (actor_shutdown_tx, actor_shutdown_rx) = oneshot::channel::<()>();
    let (accept_shutdown_tx, accept_shutdown_rx) = oneshot::channel::<()>();

    let recent_writes = RecentWrites::new();
    let init = ActorInit {
        paths: runtime.paths.clone(),
        lock_file: runtime.lock_file,
        db: runtime.db,
        audit: runtime.audit,
        stash: runtime.stash,
        recovery_report: runtime.recovery_report,
    };

    let (actor_handle, actor_join) = spawn_actor(
        config.clone(),
        init,
        recent_writes.clone(),
        actor_shutdown_rx,
    );

    let supervisor_handle = match spawn_broker_supervisor(
        config.clone(),
        runtime.paths,
        actor_handle.internal_tx.clone(),
    ) {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(error = %e, "broker supervisor init failed; continuing without broker");
            BrokerSupervisorHandle::disconnected()
        }
    };
    let _ = actor_handle
        .internal_tx
        .send(InternalMsg::AttachBrokerSupervisor(
            supervisor_handle.clone(),
        ));

    let watcher_guard = if config.enable_watcher {
        let (ext_tx, mut ext_rx) = tokio::sync::mpsc::unbounded_channel();
        let _control_tx = actor_handle.control_tx.clone();
        let internal_tx = actor_handle.internal_tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = ext_rx.recv().await {
                let _ = internal_tx.send(InternalMsg::ExternalConfigChanged(ev));
            }
        });
        spawn_config_watcher(&config.home, recent_writes, ext_tx)
    } else {
        None
    };

    let strict_peer_auth = config.is_strict_peer_auth();
    let allowed_cli_exes = config.effective_allowed_cli_exes();
    let accept_join = tokio::spawn(run_accept_loop(
        runtime.listener,
        actor_handle,
        config.expected_ui_bundle_id,
        strict_peer_auth,
        allowed_cli_exes,
        accept_shutdown_rx,
    ));

    tracing::info!(socket = %socket_path.display(), "mcp-pulsed listening");
    shutdown.await;
    tracing::info!("mcp-pulsed shutting down");

    drop(watcher_guard);
    let _ = accept_shutdown_tx.send(());
    supervisor_handle.shutdown().await;
    let _ = actor_shutdown_tx.send(());
    let _ = accept_join.await;
    let _ = actor_join.await;
    let _ = fs::remove_file(&socket_path);
    Ok(())
}

pub async fn spawn_daemon_for_test(
    config: DaemonConfig,
) -> Result<TestDaemonHandle, DaemonStartupError> {
    let runtime = acquire_and_bind(&config.home)?;
    let _ = init_daemon_logging(&runtime.paths.logs_dir);
    let paths = runtime.paths.clone();
    let socket_path = paths.socket_path.clone();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (actor_shutdown_tx, actor_shutdown_rx) = oneshot::channel::<()>();
    let (accept_shutdown_tx, accept_shutdown_rx) = oneshot::channel::<()>();

    let recent_writes = RecentWrites::new();
    let init = ActorInit {
        paths: runtime.paths,
        lock_file: runtime.lock_file,
        db: runtime.db,
        audit: runtime.audit,
        stash: runtime.stash,
        recovery_report: runtime.recovery_report,
    };

    let (actor_handle, actor_join) = spawn_actor(
        config.clone(),
        init,
        recent_writes.clone(),
        actor_shutdown_rx,
    );
    let control_tx = actor_handle.control_tx.clone();
    let internal_tx = actor_handle.internal_tx.clone();
    let supervisor_handle =
        match spawn_broker_supervisor(config.clone(), paths.clone(), internal_tx.clone()) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, "test broker supervisor init failed");
                BrokerSupervisorHandle::disconnected()
            }
        };
    let _ = internal_tx.send(InternalMsg::AttachBrokerSupervisor(
        supervisor_handle.clone(),
    ));

    let watcher_guard = if config.enable_watcher {
        let (ext_tx, mut ext_rx) = tokio::sync::mpsc::unbounded_channel();
        let itx = actor_handle.internal_tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = ext_rx.recv().await {
                let _ = itx.send(InternalMsg::ExternalConfigChanged(ev));
            }
        });
        spawn_config_watcher(&config.home, recent_writes, ext_tx)
    } else {
        None
    };

    let strict_peer_auth = config.is_strict_peer_auth();
    let allowed_cli_exes = config.effective_allowed_cli_exes();
    let accept_join = tokio::spawn(run_accept_loop(
        runtime.listener,
        actor_handle,
        config.expected_ui_bundle_id,
        strict_peer_auth,
        allowed_cli_exes,
        accept_shutdown_rx,
    ));

    let join = tokio::spawn(async move {
        let _ = shutdown_rx.await;
        drop(watcher_guard);
        let _ = accept_shutdown_tx.send(());
        supervisor_handle.shutdown().await;
        let _ = actor_shutdown_tx.send(());
        let _ = accept_join.await;
        let _ = actor_join.await;
    });

    Ok(TestDaemonHandle {
        socket_path,
        paths,
        control_tx,
        internal_tx,
        shutdown_tx: Some(shutdown_tx),
        join: Some(join),
    })
}
