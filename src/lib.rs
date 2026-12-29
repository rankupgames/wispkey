/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Library surface for vault operations and owner IPC.
 * Created: 2026-08-25
 * Last Modified: 2026-08-26
 */

#![deny(clippy::correctness)]
#![warn(clippy::suspicious, clippy::style, clippy::perf, clippy::complexity)]

/// Local builds use a separate identity even with optimizations enabled.
pub const IS_DEV: bool = !cfg!(wispkey_distribution);
pub const BUILD_VERSION: &str = if IS_DEV {
    concat!(env!("CARGO_PKG_VERSION"), "-dev")
} else {
    env!("CARGO_PKG_VERSION")
};

pub mod core;
mod extensions;
mod modules;

pub use core::{random, secure_files};
pub use extensions::browser_host;
#[doc(hidden)]
pub use modules::release;
pub use modules::{
    audit, backup, bundle, cli, cloud, doctor, env_sideload, integrate, local_import, mcp, migrate,
    owner_ipc, partition, pki, policy, proxy, sharing, usage,
};
pub(crate) use modules::{operations, owner_unlock, webhooks};
pub use operations::helper::run as run_operation_helper;
