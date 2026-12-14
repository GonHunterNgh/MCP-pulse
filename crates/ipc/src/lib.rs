pub mod broker_protocol;
pub mod errors;
pub mod framing;
pub mod framing_v2;
pub mod protocol;

pub use broker_protocol::{
    BrokerChallenge, BrokerControlCommand, BrokerControlReply, BrokerHello, BrokerHelloAck,
    BrokerPoolStatsDto, BrokerReport, LockOwnerDto, ProxyInstanceStateDto, SharedPoolEntryDto,
    BROKER_CHALLENGE_TTL_MS,
};
pub use errors::{ApiError, ConflictDetail, ErrorCode};
pub use framing::{read_frame, write_frame, FrameError, MAX_FRAME_SIZE, PROTOCOL_VERSION};
pub use framing_v2::{
    read_chunked_message, sync_framing_v2, write_chunked_message, BytePermit, ChunkedMessage,
    FrameV2Error, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE, FLAG_CONTROL, FLAG_FIN, FLAG_JSONRPC,
    GLOBAL_BROKER_BUDGET_BYTES, HARD_MAX_MESSAGE_SIZE, MAX_CHUNK_SIZE, PROTOCOL_V2_VERSION,
    STREAM_FIN_TIMEOUT_SECS,
};
pub use protocol::*;
