use std::sync::Arc;
use std::time::Duration;

use mcp_pulse_ipc::broker_protocol::{BrokerControlCommand, BrokerControlReply, BrokerReport};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, DEFAULT_MAX_MESSAGE_SIZE, FLAG_CONTROL,
    FLAG_JSONRPC, STREAM_FIN_TIMEOUT_SECS,
};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use crate::router::BrokerCore;

/// Dedicated independent Tokio task connecting to `mcp-pulsed` over `broker-ctl.sock`.
/// Never blocks on JSON-RPC I/O; replies `Ack` to `InvalidateConfig` in `< 100ms`.
pub async fn run_control_task(core: Arc<BrokerCore>) {
    let mut shutdown_rx = core.shutdown_tx.subscribe();
    let mut backoff_ms = 100u64;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        match UnixStream::connect(&core.paths.broker_ctl_socket_path).await {
            Ok(stream) => {
                backoff_ms = 100;
                if handle_control_stream(Arc::clone(&core), stream).await {
                    break;
                }
            }
            Err(_) => {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms * 2).min(2000);
            }
        }
    }
}

async fn handle_control_stream(core: Arc<BrokerCore>, stream: UnixStream) -> bool {
    let (mut reader, mut writer) = stream.into_split();
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<(u32, u8, Vec<u8>)>();
    let mut shutdown_rx = core.shutdown_tx.subscribe();

    let core_writer = Arc::clone(&core);
    let mut metrics_tick = tokio::time::interval(core.config.metrics_push_interval);
    let mut report_stream_seq: u32 = 0x8000_0001;

    let writer_task = tokio::spawn(async move {
        let mut shutdown_rx_w = core_writer.shutdown_tx.subscribe();
        loop {
            while let Some(rep) = core_writer.reports.pop_front() {
                if let Ok(bytes) = serde_json::to_vec(&rep) {
                    let sid = report_stream_seq;
                    report_stream_seq = report_stream_seq.wrapping_add(1).max(0x8000_0001);
                    if write_chunked_message(&mut writer, sid, FLAG_JSONRPC, &bytes)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }

            tokio::select! {
                _ = shutdown_rx_w.changed() => {
                    if *shutdown_rx_w.borrow() {
                        break;
                    }
                }
                maybe_reply = reply_rx.recv() => {
                    let Some((sid, flags, bytes)) = maybe_reply else { break; };
                    if write_chunked_message(&mut writer, sid, flags, &bytes).await.is_err() {
                        break;
                    }
                }
                _ = core_writer.reports.notified() => {}
                _ = metrics_tick.tick() => {
                    let stats = core_writer.pool_stats();
                    core_writer.reports.push(BrokerReport::PoolMetricsSnapshot(stats));
                }
            }
        }
    });

    let mut requested_shutdown = false;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    requested_shutdown = true;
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
                        let cmd: BrokerControlCommand = match serde_json::from_slice(&msg.payload) {
                            Ok(c) => c,
                            Err(e) => {
                                let reply = BrokerControlReply::Error(ApiError::new(
                                    ErrorCode::ErrInvalidJson,
                                    e.to_string(),
                                ));
                                if let Ok(bytes) = serde_json::to_vec(&reply) {
                                    let _ = reply_tx.send((msg.stream_id, FLAG_CONTROL, bytes));
                                }
                                continue;
                            }
                        };
                        let (reply, should_exit) = dispatch_control_command(&core, cmd).await;
                        if let Ok(bytes) = serde_json::to_vec(&reply) {
                            let _ = reply_tx.send((msg.stream_id, FLAG_CONTROL, bytes));
                        }
                        if should_exit {
                            requested_shutdown = true;
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            let _ = core.shutdown_tx.send(true);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    writer_task.abort();
    requested_shutdown
}

async fn dispatch_control_command(
    core: &Arc<BrokerCore>,
    cmd: BrokerControlCommand,
) -> (BrokerControlReply, bool) {
    match cmd {
        BrokerControlCommand::InvalidateConfig {
            server_id,
            config_version,
        } => {
            core.invalidate_config(&server_id, config_version);
            (
                BrokerControlReply::Ack {
                    config_version: Some(config_version),
                },
                false,
            )
        }
        BrokerControlCommand::WakeServer { server_id, cwd } => {
            core.wake_server(&server_id, cwd);
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::SleepServer { server_id } => {
            core.sleep_server(&server_id);
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::RefreshManifest { server_id } => {
            core.refresh_manifest(&server_id);
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::GetPoolStats => {
            (BrokerControlReply::PoolStats(core.pool_stats()), false)
        }
        BrokerControlCommand::EnterDrainMode { timeout_secs } => {
            core.enter_drain_mode(timeout_secs).await;
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::BreakServerLock { server_id } => {
            core.break_server_lock(&server_id).await;
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::Shutdown => (
            BrokerControlReply::Ack {
                config_version: None,
            },
            true,
        ),
    }
}
