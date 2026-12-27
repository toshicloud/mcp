//! Streaming encoded-variant secret redactor, from [`toshi_egress_policy`].

pub use toshi_egress_policy::stream_redactor::{
    MIN_SECRET_LEN, REDACTED_MARKER, SecretRedactor, StreamingRedactor,
};
