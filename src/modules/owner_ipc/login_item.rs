//! Starts the installed tray at macOS login through one per-user LaunchAgent.
//! The file is the setting. launchd reads it at the next login, so a change
//! never starts or stops a tray, and there is no loaded job to replace.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use crate::core::Vault;
use crate::core::{Result, VaultError};
use crate::secure_files;

const FILE_NAME: &str = "com.rankupgames.wispkey.tray.plist";
const MAX_BYTES: u64 = 16 * 1024;
const INFO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleIdentifier</key><string>com.rankupgames.wispkey.launcher</string>
    <key>CFBundleName</key><string>WispKey</string>
    <key>CFBundleExecutable</key><string>WispKey</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSUIElement</key><true/>
</dict></plist>
"#;
// Exit the launcher immediately so the next Spotlight selection runs it again.
// The CLI starts IPC if necessary. The existing unlock path raises the only tray.
const OPEN: &str = r#"#!/bin/sh
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export WISPKEY_DESKTOP_UNLOCK=1
/usr/bin/nohup "${0%/*}/wispkey-cli" tray </dev/null >/dev/null 2>&1 &
"#;
/// Everything before the program path. A file that starts differently is not ours.
const HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.rankupgames.wispkey.tray</string>
	<key>ProgramArguments</key>
	<array>
		<string>"#;
const ARGUMENTS: &str = "</string>\n\t\t<string>tray</string>\n\t</array>\n";
/// `AbandonProcessGroup` keeps the updater alive when it stops the owner that
/// launchd started. `PATH` lets the updater find the GitHub CLI.
const TAIL: &str = r#"	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
		<key>WISPKEY_DESKTOP_UNLOCK</key>
		<string>login</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>AbandonProcessGroup</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#;

const NOT_OURS: VaultError = VaultError::AuthRejected(
    "Another startup item uses the WispKey name. Remove it from ~/Library/LaunchAgents, then try again.",
);
const UNSAFE_DIRECTORY: VaultError =
    VaultError::AuthRejected("~/Library/LaunchAgents must be a folder that only you can change.");
const NOT_INSTALLED: VaultError =
    VaultError::AuthRejected("Start WispKey from an installed desktop release, then try again.");

pub(super) struct LoginItem {
    applications: PathBuf,
    file: PathBuf,
    launcher: Option<PathBuf>,
}

impl LoginItem {
    /// The login item starts the default vault only. Another vault must not
    /// change it.
    #[cfg(target_os = "macos")]
    pub(super) fn for_default_vault() -> Option<Self> {
        let home = dirs::home_dir().filter(|home| home.is_absolute())?;
        if crate::IS_DEV || Vault::vault_dir() != Vault::default_vault_dir() {
            return None;
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let bins = [home.join(".cargo/bin"), home.join(".local/bin")]
            .into_iter()
            .chain(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from))
            .chain(std::env::split_paths(&path));
        Some(Self {
            applications: home.join("Applications"),
            launcher: std::env::current_exe()
                .ok()
                .and_then(|current| stable_launcher(&current, bins)),
            file: home.join("Library/LaunchAgents").join(FILE_NAME),
        })
    }

    pub(super) fn install_desktop(&self) -> Result<()> {
        let Some(launcher) = self.launcher.as_deref() else {
            return Ok(());
        };
        let apps = &self.applications;
        let bundle = apps.join("WispKey.app");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(apps)?;
        let check_dir = |path: &Path| -> Result<()> {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_dir() || !owned(&meta) {
                return Err(VaultError::AuthRejected("Unsafe application directory"));
            }
            Ok(())
        };
        check_dir(apps)?;
        let contents = bundle.join("Contents");
        let bin = contents.join("MacOS");
        if fs::symlink_metadata(&bundle).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        {
            let stage = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(apps)?;
            let staged = stage.path().join("Contents");
            let executables = staged.join("MacOS");
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(&executables)?;
            secure_files::replace_private_in_existing_directory(
                &staged.join("Info.plist"),
                INFO.as_bytes(),
            )?;
            let script = executables.join("WispKey");
            fs::write(&script, OPEN)?;
            fs::set_permissions(script, fs::Permissions::from_mode(0o755))?;
            symlink(launcher, executables.join("wispkey-cli"))?;
            fs::rename(stage.path(), &bundle)?;
            // Later launches, including upgrades, respect Start at login being off.
            return self.set(true);
        }
        for dir in [&bundle, &contents, &bin] {
            check_dir(dir)?;
        }
        for (path, expected) in [
            (contents.join("Info.plist"), INFO),
            (bin.join("WispKey"), OPEN),
        ] {
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_file()
                || !owned(&meta)
                || meta.len() != expected.len() as u64
                || fs::read_to_string(path)? != expected
            {
                return Err(VaultError::AuthRejected(
                    "Another app uses the WispKey name",
                ));
            }
        }
        let link = bin.join("wispkey-cli");
        if fs::read_link(&link)? != launcher {
            let stage = tempfile::tempdir_in(&bin)?;
            let next = stage.path().join("next");
            symlink(launcher, &next)?;
            fs::rename(next, link)?;
        }
        Ok(())
    }

    pub(super) fn enabled(&self) -> bool {
        self.registered().is_ok_and(|item| item.is_some())
    }

    /// An existing registration can always be turned off.
    pub(super) fn supported(&self) -> bool {
        self.launcher.is_some() || self.enabled()
    }

    pub(super) fn set(&self, enabled: bool) -> Result<()> {
        let registered = self.registered()?;
        if enabled {
            let launcher = self.launcher.as_deref().ok_or(NOT_INSTALLED)?;
            self.write(registered.as_deref(), launcher)
        } else if registered.is_some() {
            Ok(fs::remove_file(&self.file)?)
        } else {
            Ok(())
        }
    }

    /// Points an existing registration at the installed release that is running.
    /// Never creates one.
    pub(super) fn refresh(&self) -> Result<()> {
        let Some(launcher) = &self.launcher else {
            return Ok(());
        };
        match self.registered()? {
            Some(registered) => self.write(Some(&registered), launcher),
            None => Ok(()),
        }
    }

    fn write(&self, registered: Option<&Path>, launcher: &Path) -> Result<()> {
        if let Some(previous) = registered {
            // An update restarts from the release directory with a minimal PATH.
            // Keep a working custom link, but upgrade direct paths to stable links.
            if previous == launcher
                || launcher
                    .canonicalize()
                    .is_ok_and(|cli| previous != cli && starts_release(previous, &cli))
            {
                return Ok(());
            }
        }
        let plist = render(launcher).ok_or(NOT_INSTALLED)?;
        let dir = self.file.parent().expect("LaunchAgents directory");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)?;
        let metadata = fs::symlink_metadata(dir)?;
        if !metadata.is_dir() || !owned(&metadata) {
            return Err(UNSAFE_DIRECTORY);
        }
        secure_files::replace_private_in_existing_directory(&self.file, plist.as_bytes())
    }

    /// Returns the registration that WispKey wrote, or an error for any other
    /// file at this path. Callers must not change another owner's file.
    fn registered(&self) -> Result<Option<PathBuf>> {
        let dir = self.file.parent().expect("LaunchAgents directory");
        match fs::symlink_metadata(dir) {
            Ok(metadata) if metadata.is_dir() && owned(&metadata) => {}
            Ok(_) => return Err(UNSAFE_DIRECTORY),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let metadata = match fs::symlink_metadata(&self.file) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_file() || !owned(&metadata) || metadata.len() > MAX_BYTES {
            return Err(NOT_OURS);
        }
        let plist = fs::read_to_string(&self.file).map_err(|_| NOT_OURS)?;
        let program = plist
            .strip_prefix(HEAD)
            .and_then(|rest| rest.split_once(ARGUMENTS));
        match program {
            Some((program, TAIL))
                if program.starts_with('/')
                    && program.ends_with("/wispkey")
                    && !program.contains('<') =>
            {
                let path = PathBuf::from(
                    program
                        .replace("&lt;", "<")
                        .replace("&gt;", ">")
                        .replace("&amp;", "&"),
                );
                if render(&path).as_deref() != Some(&plist) {
                    return Err(NOT_OURS);
                }
                Ok(Some(path))
            }
            _ => Err(NOT_OURS),
        }
    }
}

/// True for a file that only this user can change.
fn owned(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0
}

fn render(launcher: &Path) -> Option<String> {
    let program = launcher.to_str()?;
    if program.chars().any(char::is_control) {
        return None;
    }
    let program = program
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Some(format!("{HEAD}{program}{ARGUMENTS}{TAIL}"))
}

/// Finds the path that starts this installed release after later upgrades.
/// Release directories can have a version in their name, so a link that
/// resolves to the running release wins over its real path.
fn stable_launcher(current: &Path, bins: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    let cli = current.canonicalize().ok()?;
    let release = cli.parent()?;
    let tray = release.join("wispkey-tray");
    let installed = cli.file_name()? == "wispkey"
        && release.join("VERSION").is_file()
        && [&cli, &tray].iter().all(|program| {
            fs::symlink_metadata(program)
                .is_ok_and(|metadata| metadata.is_file() && owned(&metadata))
        });
    if !installed {
        return None;
    }
    bins.into_iter()
        .map(|bin| bin.join("wispkey"))
        .chain([current.to_owned()])
        .find(|link| starts_release(link, &cli))
        .or_else(|| Some(cli.clone()))
}

fn starts_release(link: &Path, cli: &Path) -> bool {
    link.is_absolute()
        && link.canonicalize().is_ok_and(|path| path == cli)
        && link
            .with_file_name("wispkey-tray")
            .canonicalize()
            .is_ok_and(|path| path == cli.with_file_name("wispkey-tray"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(root: &Path, version: &str) -> PathBuf {
        let dir = root.join("Application Support/A&B").join(version);
        fs::create_dir_all(&dir).unwrap();
        for name in ["wispkey", "wispkey-tray", "VERSION"] {
            fs::write(dir.join(name), "synthetic").unwrap();
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    fn link(release: &Path, bin: &Path) {
        fs::create_dir_all(bin).unwrap();
        for name in ["wispkey", "wispkey-tray"] {
            let _ = fs::remove_file(bin.join(name));
            symlink(release.join(name), bin.join(name)).unwrap();
        }
    }

    fn item(root: &Path, launcher: Option<PathBuf>) -> LoginItem {
        LoginItem {
            applications: root.join("Applications"),
            file: root.join("Library/LaunchAgents").join(FILE_NAME),
            launcher,
        }
    }

    #[test]
    fn spotlight_rejects_an_existing_group_writable_bundle() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let app = item(&root, Some(release(&root, "first").join("wispkey")));
        app.install_desktop().unwrap();
        let bundle = app.applications.join("WispKey.app");
        for path in ["", "Contents", "Contents/MacOS", "Contents/Info.plist"] {
            assert!(owned(&fs::symlink_metadata(bundle.join(path)).unwrap()));
        }
        fs::set_permissions(&bundle, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            app.install_desktop(),
            Err(VaultError::AuthRejected("Unsafe application directory"))
        ));
        assert_eq!(fs::metadata(bundle).unwrap().mode() & 0o777, 0o775);
    }

    #[test]
    fn spotlight_follows_upgrades_without_reenabling_login() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let cli = release(&root, "first").join("wispkey");
        let first = item(&root, Some(cli.clone()));
        first.install_desktop().unwrap();
        assert!(first.enabled());
        let bin = first.applications.join("WispKey.app/Contents/MacOS");
        let script = bin.join("WispKey");
        assert_eq!(fs::read_link(bin.join("wispkey-cli")).unwrap(), cli);
        first.set(false).unwrap();
        let next = release(&root, "second").join("wispkey");
        let updated = item(&root, Some(next.clone()));
        updated.install_desktop().unwrap();
        assert!(!updated.enabled());
        assert_eq!(fs::read_link(bin.join("wispkey-cli")).unwrap(), next);
        assert_eq!(fs::read_to_string(&script).unwrap(), OPEN);
        assert_ne!(fs::metadata(&script).unwrap().mode() & 0o100, 0);
        #[cfg(target_os = "macos")]
        assert_eq!(
            plist_value(&bin.join("../Info.plist"), "CFBundleExecutable"),
            "WispKey"
        );
        fs::write(&script, "foreign").unwrap();
        assert!(first.install_desktop().is_err());
        assert_eq!(fs::read_to_string(script).unwrap(), "foreign");
        assert_eq!(fs::read_link(bin.join("wispkey-cli")).unwrap(), next);
    }

    /// Reads one value the way launchd does, without loading the job.
    #[cfg(target_os = "macos")]
    fn plist_value(file: &Path, key: &str) -> String {
        let output = std::process::Command::new("/usr/bin/plutil")
            .args(["-extract", key, "raw", "-o", "-"])
            .arg(file)
            .output()
            .unwrap();
        assert!(output.status.success(), "{key}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn turning_it_on_registers_one_interactive_login_start() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let launcher = release(&root, "desktop-v1.0.0").join("wispkey");
        let item = item(&root, Some(launcher.clone()));
        assert!(item.supported() && !item.enabled());
        item.refresh().unwrap();
        assert!(!item.enabled(), "a start must never opt the owner in");

        item.set(true).unwrap();
        item.set(true).unwrap();
        assert!(item.enabled());
        let value = |key: &str| plist_value(&item.file, key);
        assert_eq!(value("Label"), "com.rankupgames.wispkey.tray");
        assert_eq!(value("ProgramArguments"), "2");
        assert_eq!(value("ProgramArguments.0"), launcher.to_str().unwrap());
        assert_eq!(value("ProgramArguments.1"), "tray");
        let unlock = format!("EnvironmentVariables.{}", super::super::UNLOCK_ENV);
        assert_eq!(value(&unlock), super::super::LOGIN_UNLOCK);
        assert_eq!(value("RunAtLoad"), "true");
        assert_eq!(value("AbandonProcessGroup"), "true");
        assert!(
            !fs::read_to_string(&item.file)
                .unwrap()
                .contains("KeepAlive")
        );

        item.set(false).unwrap();
        item.set(false).unwrap();
        assert!(!item.enabled());
        let left = fs::read_dir(item.file.parent().unwrap()).unwrap().count();
        assert_eq!(left, 0);
    }

    #[test]
    fn another_owners_startup_item_is_never_changed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let item = item(&root, Some(release(&root, "v1").join("wispkey")));
        item.set(true).unwrap();
        let ours = fs::read_to_string(&item.file).unwrap();
        let refused = |item: &LoginItem| {
            assert!(!item.enabled());
            assert!(item.set(true).is_err());
            assert!(item.set(false).is_err());
            assert!(item.refresh().is_err());
        };

        let foreign = ours.replace("<string>tray</string>", "<string>serve</string>");
        fs::write(&item.file, &foreign).unwrap();
        refused(&item);
        assert_eq!(fs::read_to_string(&item.file).unwrap(), foreign);

        let modified = ours.replace("RunAtLoad", "KeepAlive");
        fs::write(&item.file, &modified).unwrap();
        refused(&item);
        assert_eq!(fs::read_to_string(&item.file).unwrap(), modified);

        fs::write(&item.file, &ours).unwrap();
        let agents = item.file.parent().unwrap();
        let redirected = root.join("redirected");
        fs::rename(agents, &redirected).unwrap();
        symlink(&redirected, agents).unwrap();
        refused(&item);
        assert_eq!(fs::read_to_string(&item.file).unwrap(), ours);
        fs::remove_file(agents).unwrap();
        fs::rename(&redirected, agents).unwrap();
        fs::set_permissions(&item.file, fs::Permissions::from_mode(0o666)).unwrap();
        refused(&item);

        let target = root.join("elsewhere.plist");
        fs::write(&target, &ours).unwrap();
        fs::remove_file(&item.file).unwrap();
        symlink(&target, &item.file).unwrap();
        refused(&item);
        assert_eq!(fs::read_to_string(&target).unwrap(), ours);

        fs::remove_file(&item.file).unwrap();
        let agents = item.file.parent().unwrap();
        fs::set_permissions(agents, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(item.set(true).is_err());
        assert!(!item.file.exists());
    }

    #[test]
    fn update_preserves_a_custom_link_outside_the_login_path() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let bin = root.join("A&B <custom>");
        let installed = release(&root, "v1");
        link(&installed, &bin);
        let cli = installed.join("wispkey");
        let custom = bin.join("wispkey");
        item(&root, stable_launcher(&cli, [bin.clone()]))
            .set(true)
            .unwrap();
        let restarted = item(&root, stable_launcher(&cli, []));
        restarted.refresh().unwrap();
        assert_eq!(restarted.registered().unwrap(), Some(custom));
        fs::remove_file(bin.join("wispkey-tray")).unwrap();
        restarted.refresh().unwrap();
        assert_eq!(restarted.registered().unwrap(), Some(cli));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_registration_follows_upgrades_instead_of_a_version_path() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let bin = root.join("bin");
        let old = release(&root, "desktop-v1.0.0");
        // The updater restarts the owner from its real, versioned path.
        let launcher = |release: &Path| stable_launcher(&release.join("wispkey"), [bin.clone()]);
        assert_eq!(launcher(&old), Some(old.join("wispkey")));
        item(&root, launcher(&old)).set(true).unwrap();

        // Starting an installed release moves an existing registration to its link.
        let new = release(&root, "desktop-v1.1.0");
        link(&new, &bin);
        assert_eq!(launcher(&old), Some(old.join("wispkey")));
        let current = item(&root, launcher(&new));
        current.refresh().unwrap();
        assert_eq!(
            plist_value(&current.file, "ProgramArguments.0"),
            bin.join("wispkey").to_str().unwrap()
        );

        // A link without its own tray cannot start the release.
        fs::remove_file(bin.join("wispkey-tray")).unwrap();
        assert_eq!(launcher(&new), Some(new.join("wispkey")));
    }

    #[test]
    fn only_an_installed_release_can_register_but_any_build_can_turn_it_off() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let launcher = |dir: &Path| stable_launcher(&dir.join("wispkey"), []);
        for missing in ["VERSION", "wispkey-tray"] {
            let build = release(&root, missing);
            fs::remove_file(build.join(missing)).unwrap();
            assert_eq!(launcher(&build), None, "{missing}");
        }
        let shared = release(&root, "shared");
        fs::set_permissions(
            shared.join("wispkey-tray"),
            fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert_eq!(launcher(&shared), None);

        let build = item(&root, None);
        assert!(!build.supported() && build.set(true).is_err());
        let installed = release(&root, "v1");
        item(&root, launcher(&installed)).set(true).unwrap();
        build.refresh().unwrap();
        assert!(build.supported() && build.enabled());
        build.set(false).unwrap();
        assert!(!build.enabled());
    }
}
