//! Windows injection engine: process inspection, DLL injection/ejection,
//! named-pipe IPC sessions and the runtime engine coordinating everything.

#![cfg(windows)]

pub mod engine;
pub mod hook_dll;
pub mod inject;
pub mod pipe;
pub mod process;
pub mod profile_test;
pub mod winutil;

pub use engine::{
    CONNECTION_CAPACITY, ConnectionInfo, ConnectionSnapshot, Engine, EngineError, EngineOptions,
    LOG_CAPACITY, LogEntry, RuleApplyOutcome, SessionInfo, SessionState, UnloadOutcome,
    build_hook_config,
};
pub use inject::InjectError;
pub use process::{Arch, ProcessInfo};
pub use profile_test::{TestError, TestOutcome};
