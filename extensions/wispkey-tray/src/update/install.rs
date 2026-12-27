//! Run the install outside the tray so Windows can release the old executable.

use super::*;
use std::net::SocketAddr;
use std::process::Child;
use wispkey::owner_ipc;
use wispkey::proxy::lifecycle::{self, ProxyState};

const HANDOFF: &str = "handoff";
const HELPER: &str = if cfg!(windows) {
    "apply-update.exe"
} else {
    "apply-update"
};

pub(super) fn quiet(mut command: Command) -> Command {
    command.stdin(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    command
}

pub(super) fn launch(prepared: &Prepared) -> io::Result<File> {
    let root = prepared.staging.path();
    let lock = File::create(root.join(HANDOFF))?;
    lock.lock_exclusive()?;
    let helper = root.join(HELPER);
    fs::copy(prepared.install.join(TRAY), &helper)?;
    let mut command = Command::new(helper);
    command
        .arg(INSTALL_ARG)
        .arg(&prepared.install)
        .arg(&prepared.release.version)
        .arg(&prepared.release.commit)
        .current_dir(root)
        .env(
            "WISPKEY_VAULT_PATH",
            std::path::absolute(wispkey::core::Vault::vault_dir())?,
        )
        .stdout(Stdio::null());
    quiet(command).spawn()?;
    Ok(lock)
}

pub(super) fn apply(install: &Path, version: &str, commit: &str) -> io::Result<()> {
    let helper = std::env::current_exe()?.canonicalize()?;
    let root = helper
        .parent()
        .ok_or_else(|| io::Error::other("invalid installer path"))?;
    if helper.file_name().and_then(|name| name.to_str()) != Some(HELPER)
        || !root
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(".wispkey-update-"))
        || install.parent() != root.parent()
        || install.canonicalize()? != install
        || stable_version(version).is_none_or(|version| Some(version) <= stable_version(CURRENT))
        || !valid_hex(commit, 40)
    {
        return Err(io::Error::other("invalid install directory"));
    }

    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| io::Error::other("TLS setup failed"))?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join(HANDOFF))?;
    let mut locked = false;
    for _ in 0..100 {
        match FileExt::try_lock_exclusive(&lock) {
            Ok(()) => {
                locked = true;
                break;
            }
            Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    }
    if !locked {
        return Err(io::Error::other("the old tray did not exit"));
    }
    let result = verify_handoff(root, version, commit);
    let result = match result {
        Ok(()) => tokio::runtime::Runtime::new()?.block_on(install_bundle(install, root)),
        Err(error) => {
            spawn(install, &["tray"], |command| {
                command.env(RESULT_ENV, "failed");
            })?;
            Err(error)
        }
    };
    drop(lock);
    // Windows keeps the helper executable mapped until exit. Its private
    // staging directory may retain that file, but never the downloaded bundle.
    if !root.join("previous").exists() {
        let _ = fs::remove_dir_all(root);
    }
    result
}

fn verify_handoff(root: &Path, version: &str, commit: &str) -> io::Result<()> {
    let archive = platform_archive().ok_or_else(|| io::Error::other("unsupported platform"))?;
    let archive = root.join(archive);
    attest(&archive, commit).map_err(io::Error::other)?;
    let bundle = root.join("bundle");
    fs::create_dir(&bundle)?;
    stage_bundle(&archive, &bundle, version, commit).map_err(io::Error::other)
}

async fn owner_command(method: &str) -> io::Result<Value> {
    let reply = owner_ipc::call(
        &owner_ipc::socket_path(),
        json!({"id":"desktop-update","method":method}),
    )
    .await
    .map_err(io::Error::other)?;
    if reply["ok"] != true {
        return Err(io::Error::other("owner IPC rejected the update"));
    }
    Ok(reply["result"].clone())
}

struct ProxyLaunch {
    listener: String,
    project: Option<String>,
}

async fn proxy_launch() -> io::Result<Option<ProxyLaunch>> {
    let status = lifecycle::read_status().await;
    match status.state {
        ProxyState::Stopped | ProxyState::Stale => Ok(None),
        ProxyState::Running if status.healthy => {
            let meta = status
                .metadata
                .ok_or_else(|| io::Error::other("missing proxy metadata"))?;
            let [listener] = meta.listeners.as_slice() else {
                return Err(io::Error::other("unsupported proxy listeners"));
            };
            let parsed = listener
                .address
                .strip_prefix("tcp://")
                .and_then(|addr| addr.parse::<SocketAddr>().ok());
            if meta.mode != "standalone"
                || listener.require_identity
                || parsed.is_none_or(|addr| !addr.ip().is_loopback())
            {
                return Err(io::Error::other("stop the custom proxy before installing"));
            }
            Ok(Some(ProxyLaunch {
                listener: listener.address.clone(),
                project: meta.project_scope,
            }))
        }
        _ => Err(io::Error::other("the current proxy is not healthy")),
    }
}

fn spawn(install: &Path, args: &[&str], configure: impl FnOnce(&mut Command)) -> io::Result<Child> {
    let mut command = Command::new(install.join(CLI));
    command
        .args(args)
        .current_dir(install)
        .stdout(Stdio::null())
        .env_remove("WISPKEY_PASSWORD")
        .env_remove(owner_ipc::UNLOCK_ENV)
        .env_remove(RESULT_ENV);
    configure(&mut command);
    quiet(command).spawn()
}

async fn wait_owner(commit: &str, pid: u32) -> io::Result<()> {
    for _ in 0..100 {
        if owner_command("status")
            .await
            .is_ok_and(|status| status["desktop_build"] == commit && status["owner_pid"] == pid)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(io::Error::other("the installed owner did not start"))
}

async fn stop_owner() -> io::Result<()> {
    owner_command("shutdown").await?;
    for _ in 0..100 {
        if !owner_ipc::is_live().await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(io::Error::other("the old owner did not exit"))
}

async fn start_proxy(install: &Path, proxy: &ProxyLaunch) -> io::Result<Child> {
    let mut args = vec![
        "serve",
        "--listen",
        &proxy.listener,
        "--no-require-identity",
    ];
    if proxy.project.is_none() {
        args.push("--all-projects");
    }
    let mut process = spawn(install, &args, |command| {
        if let Some(project) = &proxy.project {
            command.env("WISPKEY_PROJECT", project);
        }
    })?;
    for _ in 0..100 {
        let status = lifecycle::read_status().await;
        if status.healthy && status.metadata.is_some_and(|meta| meta.pid == process.id()) {
            return Ok(process);
        }
        if process.try_wait()?.is_some() {
            return Err(io::Error::other("the installed proxy exited"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = process.kill();
    let _ = process.wait();
    Err(io::Error::other(
        "the installed proxy did not become healthy",
    ))
}

async fn install_bundle(install: &Path, root: &Path) -> io::Result<()> {
    let bundle = root.join("bundle");
    let previous = root.join("previous");
    let mut old_proxy = None;
    let mut proxy_stopped = false;
    let mut old_owner_stopped = false;
    let mut candidate_owner = None;
    let mut candidate_proxy = None;

    let result = async {
        let (old_version, old_commit) =
            manifest(install).ok_or_else(|| io::Error::other("missing installed version"))?;
        let (version, commit) =
            manifest(&bundle).ok_or_else(|| io::Error::other("missing update version"))?;
        if old_version != CURRENT
            || stable_version(&version) <= stable_version(&old_version)
            || !exact_bundle(install)
            || !exact_bundle(&bundle)
            || previous.exists()
        {
            return Err(io::Error::other("unsafe install layout"));
        }
        let owner = owner_command("status").await?;
        if owner["desktop_build"] != old_commit || owner["relay_pending"] != false {
            return Err(io::Error::other(
                "the desktop owner changed or an approval is pending",
            ));
        }
        old_proxy = proxy_launch().await?;
        if old_proxy.is_some() {
            lifecycle::stop_owned_proxy("desktop update")
                .await
                .map_err(io::Error::other)?;
            proxy_stopped = true;
        }
        stop_owner().await?;
        old_owner_stopped = true;

        swap_install(install, &bundle, &previous)?;
        candidate_owner = Some(spawn(install, &["tray", "--ipc-only"], |_| {})?);
        wait_owner(&commit, candidate_owner.as_ref().unwrap().id()).await?;
        if let Some(proxy) = &old_proxy {
            candidate_proxy = Some(start_proxy(install, proxy).await?);
        }
        spawn(install, &["tray"], |command| {
            command.env(RESULT_ENV, "installed");
        })?;
        Ok::<_, io::Error>(())
    }
    .await;

    if result.is_err() {
        if let Some(mut child) = candidate_proxy {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut child) = candidate_owner {
            let _ = child.kill();
            let _ = child.wait();
        }
        if previous.exists() {
            if install.exists() {
                fs::rename(install, &bundle)?;
            }
            fs::rename(&previous, install)?;
        }
        if old_owner_stopped && let Some((_, commit)) = manifest(install) {
            let owner = spawn(install, &["tray", "--ipc-only"], |_| {})?;
            wait_owner(&commit, owner.id()).await?;
        }
        if proxy_stopped && let Some(proxy) = &old_proxy {
            start_proxy(install, proxy).await?;
        }
        spawn(install, &["tray"], |command| {
            command.env(RESULT_ENV, "failed");
        })?;
    } else {
        let _ = fs::remove_dir_all(previous);
    }
    result
}

fn swap_install(install: &Path, bundle: &Path, previous: &Path) -> io::Result<()> {
    fs::rename(install, previous)?;
    if let Err(error) = fs::rename(bundle, install) {
        fs::rename(previous, install)?;
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_install_restores_the_original_release_path() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("install");
        let previous = temp.path().join("previous");
        fs::create_dir(&install).unwrap();
        fs::write(install.join("VERSION"), "original").unwrap();
        assert!(swap_install(&install, &temp.path().join("missing"), &previous).is_err());
        assert_eq!(
            fs::read_to_string(install.join("VERSION")).unwrap(),
            "original"
        );
        assert!(!previous.exists());
    }
}
