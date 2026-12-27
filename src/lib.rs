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

pub mod core;
mod extensions;
mod modules;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod usage;

pub use core::{random, secure_files};
pub use extensions::browser_host;
pub use modules::{
    audit, backup, bundle, cli, cloud, doctor, env_sideload, integrate, local_import, mcp, migrate,
    owner_ipc, partition, pki, policy, proxy, sharing,
};
pub(crate) use modules::{operations, webhooks};
pub use operations::helper::run as run_operation_helper;
