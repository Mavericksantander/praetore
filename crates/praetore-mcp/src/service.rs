//! `praetore-mcp service`: a per-user launchd agent (macOS) that keeps
//! `praetore-mcp dashboard` running, so the page is there without a
//! terminal.
//!
//! The agent can only be the read-only dashboard: [`ServiceSpec`] has no
//! field for a command, and its arguments are built in one place
//! ([`ServiceSpec::program_arguments`]). States and transitions:
//!
//! ```text
//! Absent --install--> Running          (write plist, bootstrap)
//! Running --install, same spec--> Running            (nothing done)
//! Running --install, other spec--> Running           (bootout, write, bootstrap)
//! Stopped --install--> Running         (plist present, not loaded or its
//!                                       page silent: bootout, bootstrap)
//! any --install, port busy / bootstrap fails / page silent--> Absent
//!                                      (bootout if loaded, plist removed)
//! any --uninstall--> Absent            (bootout, remove plist)
//! ```
//!
//! Invariant: `install` returns `Ok` only when the plist on disk is byte
//! for byte [`ServiceSpec::plist`] of the spec it was given, launchd has it
//! loaded and the page answered on the port. After it returns `Err` from
//! any step past stopping an old agent, nothing is loaded and no plist is
//! left to start at the next login.

use crate::{fsutil, shown::Show};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

/// The launchd label, and the plist's file name without `.plist`.
pub const LABEL: &str = "praetore-mcp.dashboard";

/// What the agent runs: this binary's `dashboard` for one home on one port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    exe: String,
    home: String,
    port: u16,
    log: String,
}

/// A path the plist can carry: absolute, UTF-8, no control characters (XML
/// 1.0 has no way to write most of them).
fn plist_path(what: &str, path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{what} path is not UTF-8: {}", path.shown()))?;
    if !path.is_absolute() {
        return Err(format!("{what} path is not absolute: {}", path.shown()));
    }
    if text.chars().any(char::is_control) {
        return Err(format!(
            "{what} path has a control character: {}",
            path.shown()
        ));
    }
    Ok(text.to_owned())
}

/// Text inside a plist `<string>`.
fn xml_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

impl ServiceSpec {
    /// `port` 0 is refused: the agent restarts, and the page needs one
    /// address to keep.
    pub fn new(exe: &Path, home: &Path, port: u16, log: &Path) -> Result<Self, String> {
        if port == 0 {
            return Err(
                "--port 0 picks a new port at every start; a service needs a fixed one".into(),
            );
        }
        Ok(Self {
            exe: plist_path("praetore-mcp executable", exe)?,
            home: plist_path("home", home)?,
            port,
            log: plist_path("log", log)?,
        })
    }

    /// The only command the agent runs.
    pub fn program_arguments(&self) -> [String; 6] {
        [
            self.exe.clone(),
            "dashboard".into(),
            "--dir".into(),
            self.home.clone(),
            "--port".into(),
            self.port.to_string(),
        ]
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    pub fn log(&self) -> &str {
        &self.log
    }

    /// The LaunchAgent. It starts at login, is restarted only after a
    /// crash (an exit, for example a busy port, is left for `service
    /// status` and the log to show), and runs as a background process.
    pub fn plist(&self) -> String {
        let arguments: String = self
            .program_arguments()
            .iter()
            .map(|argument| format!("    <string>{}</string>\n", xml_text(argument)))
            .collect();
        let log = xml_text(&self.log);
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
{arguments}\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <dict>\n\
    <key>Crashed</key>\n\
    <true/>\n\
  </dict>\n\
  <key>ProcessType</key>\n\
  <string>Background</string>\n\
  <key>StandardOutPath</key>\n\
  <string>{log}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{log}</string>\n\
</dict>\n\
</plist>\n"
        )
    }
}

/// `<agents>/<LABEL>.plist`.
pub fn plist_file(agents: &Path) -> PathBuf {
    agents.join(format!("{LABEL}.plist"))
}

/// What launchd is asked to do. [`SystemLaunchd`] runs `launchctl`; tests
/// record the calls.
pub trait Launchd {
    /// True when the agent is loaded in this user's session.
    fn loaded(&self) -> Result<bool, String>;
    /// Loads and starts the agent described by `plist`.
    fn bootstrap(&self, plist: &Path) -> Result<(), String>;
    /// Stops and unloads the agent.
    fn bootout(&self) -> Result<(), String>;
}

/// Whether something answers on the dashboard's port. [`LoopbackPage`]
/// connects to 127.0.0.1; tests answer from a script.
pub trait Page {
    /// One attempt, now.
    fn answers(&self, port: u16) -> bool;
    /// True once it answers; false if it does not within the wait.
    fn comes_up(&self, port: u16) -> bool;
}

/// TCP connections to `127.0.0.1:<port>`.
pub struct LoopbackPage;

impl LoopbackPage {
    const ATTEMPT: std::time::Duration = std::time::Duration::from_millis(200);
    /// With [`Self::ATTEMPT`] between attempts: about ten seconds.
    const ATTEMPTS: u32 = 50;
}

impl Page for LoopbackPage {
    fn answers(&self, port: u16) -> bool {
        let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        std::net::TcpStream::connect_timeout(&address, Self::ATTEMPT).is_ok()
    }

    fn comes_up(&self, port: u16) -> bool {
        for _ in 0..Self::ATTEMPTS {
            if self.answers(port) {
                return true;
            }
            std::thread::sleep(Self::ATTEMPT);
        }
        false
    }
}

/// `/bin/launchctl` in the `gui/<uid>` domain of the calling user.
#[cfg(target_os = "macos")]
pub struct SystemLaunchd {
    uid: u32,
}

#[cfg(target_os = "macos")]
impl SystemLaunchd {
    const LAUNCHCTL: &'static str = "/bin/launchctl";

    pub fn for_this_user() -> Self {
        Self {
            // SAFETY: getuid has no preconditions and cannot fail.
            uid: unsafe { libc::getuid() },
        }
    }

    fn run(&self, arguments: &[&str]) -> Result<std::process::Output, String> {
        std::process::Command::new(Self::LAUNCHCTL)
            .args(arguments)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", Self::LAUNCHCTL))
    }

    fn checked(&self, arguments: &[&str]) -> Result<(), String> {
        let output = self.run(arguments)?;
        if output.status.success() {
            return Ok(());
        }
        Err(format!(
            "{} {} failed ({}): {}",
            Self::LAUNCHCTL,
            arguments.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(target_os = "macos")]
impl Launchd for SystemLaunchd {
    fn loaded(&self) -> Result<bool, String> {
        let target = format!("gui/{}/{LABEL}", self.uid);
        Ok(self.run(&["print", &target])?.status.success())
    }

    fn bootstrap(&self, plist: &Path) -> Result<(), String> {
        let plist = plist
            .to_str()
            .ok_or_else(|| format!("plist path is not UTF-8: {}", plist.shown()))?;
        self.checked(&["bootstrap", &format!("gui/{}", self.uid), plist])
    }

    fn bootout(&self) -> Result<(), String> {
        self.checked(&["bootout", &format!("gui/{}/{LABEL}", self.uid)])
    }
}

/// The plist on disk, compared with a spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDisk {
    Absent,
    /// Byte for byte the plist of the spec.
    Current,
    /// A plist for another binary, home, port or version of this file.
    Different,
}

pub fn on_disk(agents: &Path, spec: &ServiceSpec) -> Result<OnDisk, String> {
    let file = plist_file(agents);
    match fs::read(&file) {
        Ok(bytes) if bytes == spec.plist().as_bytes() => Ok(OnDisk::Current),
        Ok(_) => Ok(OnDisk::Different),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(OnDisk::Absent),
        Err(error) => Err(format!("cannot read {}: {error}", file.shown())),
    }
}

/// What `install` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The plist was current, loaded, and its page answered.
    Unchanged,
    /// There was no plist.
    Installed,
    /// Another plist was replaced.
    Replaced,
    /// The plist was current, but it was not loaded or its page was silent.
    Started,
}

/// What `install` would do, without doing it.
pub fn plan(
    agents: &Path,
    spec: &ServiceSpec,
    launchd: &dyn Launchd,
    page: &dyn Page,
) -> Result<Applied, String> {
    Ok(match on_disk(agents, spec)? {
        OnDisk::Current if launchd.loaded()? && page.answers(spec.port) => Applied::Unchanged,
        OnDisk::Current => Applied::Started,
        OnDisk::Absent => Applied::Installed,
        OnDisk::Different => Applied::Replaced,
    })
}

/// The plist's mode, set whatever the umask is: launchd refuses a plist
/// that group or others can write.
#[cfg(unix)]
fn set_plist_mode(file: &fs::File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o644))
}

#[cfg(not(unix))]
fn set_plist_mode(_file: &fs::File) -> io::Result<()> {
    Ok(())
}

/// Writes `text` to `file` (mode 0644) through a new temporary file in the
/// same directory and a rename, so `file` is never half written.
fn write_plist(file: &Path, text: &str) -> Result<(), String> {
    let directory = file.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(directory)
        .map_err(|e| format!("cannot create {}: {e}", directory.shown()))?;
    let temporary = directory.join(format!(
        ".{LABEL}.praetore-tmp-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let written = fsutil::create_new(&temporary, 0o600)
        .and_then(|mut new| {
            set_plist_mode(&new)?;
            new.write_all(text.as_bytes())?;
            new.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, file))
        .and_then(|()| fsutil::sync_dir(directory));
    written.map_err(|error| {
        let _ = fs::remove_file(&temporary);
        format!("cannot write {}: {error}", file.shown())
    })
}

fn remove_plist(file: &Path) -> Result<bool, String> {
    match fs::remove_file(file) {
        Ok(()) => {
            let _ = fsutil::sync_dir(file.parent().unwrap_or(Path::new(".")));
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("cannot remove {}: {error}", file.shown())),
    }
}

/// Brings the agent to `spec`, loaded and answering. See the module's
/// states.
pub fn install(
    agents: &Path,
    spec: &ServiceSpec,
    launchd: &dyn Launchd,
    page: &dyn Page,
) -> Result<Applied, String> {
    let applied = plan(agents, spec, launchd, page)?;
    if applied == Applied::Unchanged {
        return Ok(applied);
    }
    let file = plist_file(agents);
    if launchd.loaded()? {
        launchd.bootout()?;
    }
    let started = (|| {
        // Asked before the agent exists, so an answer after the bootstrap
        // is the agent's and not another program's.
        if page.answers(spec.port) {
            return Err(format!(
                "port {} on 127.0.0.1 is already in use (a dashboard running in a terminal?); stop it or pick another --port",
                spec.port
            ));
        }
        if applied != Applied::Started {
            write_plist(&file, &spec.plist())?;
        }
        launchd.bootstrap(&file)?;
        if page.comes_up(spec.port) {
            return Ok(());
        }
        let stopped = match launchd.loaded() {
            Ok(true) => launchd.bootout().err(),
            Ok(false) => None,
            Err(error) => Some(error),
        };
        Err(format!(
            "launchd started the agent but the page did not answer at {} (log: {}). macOS can hold a program kept in Desktop, Documents or Downloads: keep the praetore-mcp binary elsewhere{}",
            spec.url(),
            spec.log,
            stopped.map_or(String::new(), |error| format!("; {error}"))
        ))
    })();
    if let Err(error) = started {
        // Not left behind to start, unannounced, at the next login.
        return Err(match remove_plist(&file) {
            Ok(true) => format!("{error}; removed {}", file.shown()),
            Ok(false) => error,
            Err(remove_error) => format!("{error}; {remove_error}"),
        });
    }
    Ok(applied)
}

/// Stops the agent and removes its plist. `false` when there was neither.
pub fn uninstall(agents: &Path, launchd: &dyn Launchd) -> Result<bool, String> {
    let loaded = launchd.loaded()?;
    if loaded {
        launchd.bootout()?;
    }
    Ok(remove_plist(&plist_file(agents))? || loaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Records what it is asked; `fail_bootstrap` makes the load fail.
    #[derive(Default)]
    struct Fake {
        loaded: RefCell<bool>,
        fail_bootstrap: bool,
        calls: RefCell<Vec<String>>,
    }

    impl Launchd for Fake {
        fn loaded(&self) -> Result<bool, String> {
            Ok(*self.loaded.borrow())
        }
        fn bootstrap(&self, plist: &Path) -> Result<(), String> {
            // launchd reads the file it is given: it must be whole by now.
            let text = fs::read_to_string(plist).map_err(|e| e.to_string())?;
            assert!(text.ends_with("</plist>\n"), "{text}");
            self.calls.borrow_mut().push("bootstrap".into());
            if self.fail_bootstrap {
                return Err("bootstrap failed".into());
            }
            *self.loaded.borrow_mut() = true;
            Ok(())
        }
        fn bootout(&self) -> Result<(), String> {
            assert!(*self.loaded.borrow(), "bootout of an agent not loaded");
            self.calls.borrow_mut().push("bootout".into());
            *self.loaded.borrow_mut() = false;
            Ok(())
        }
    }

    /// `busy`: something answers before the agent is loaded. `up`: the
    /// agent's page answers after it.
    struct FakePage {
        busy: bool,
        up: bool,
    }

    /// Nothing on the port yet; the agent's page answers once loaded.
    const UP: FakePage = FakePage {
        busy: false,
        up: true,
    };

    /// A page that already answers: an installed agent that works.
    const ANSWERING: FakePage = FakePage {
        busy: true,
        up: true,
    };

    impl Page for FakePage {
        fn answers(&self, _port: u16) -> bool {
            self.busy
        }
        fn comes_up(&self, _port: u16) -> bool {
            self.up
        }
    }

    fn spec(port: u16) -> ServiceSpec {
        ServiceSpec::new(
            Path::new("/opt/bin/praetore-mcp"),
            Path::new("/Users/u/.praetore/mcp"),
            port,
            Path::new("/Users/u/Library/Logs/praetore-mcp-dashboard.log"),
        )
        .unwrap()
    }

    fn calls(fake: &Fake) -> Vec<String> {
        fake.calls.borrow().clone()
    }

    #[test]
    fn the_agent_runs_only_the_dashboard_of_one_home_on_one_port() {
        let spec = spec(8787);
        assert_eq!(
            spec.program_arguments(),
            [
                "/opt/bin/praetore-mcp",
                "dashboard",
                "--dir",
                "/Users/u/.praetore/mcp",
                "--port",
                "8787"
            ]
        );
        let plist = spec.plist();
        // Every <string> of the plist: the label, the six arguments, the
        // process type and the log twice. Nothing else can be run.
        let strings: Vec<&str> = plist
            .split("<string>")
            .skip(1)
            .map(|rest| rest.split("</string>").next().unwrap())
            .collect();
        assert_eq!(
            strings,
            [
                LABEL,
                "/opt/bin/praetore-mcp",
                "dashboard",
                "--dir",
                "/Users/u/.praetore/mcp",
                "--port",
                "8787",
                "Background",
                "/Users/u/Library/Logs/praetore-mcp-dashboard.log",
                "/Users/u/Library/Logs/praetore-mcp-dashboard.log",
            ]
        );
        assert_eq!(spec.url(), "http://127.0.0.1:8787/");
    }

    #[test]
    fn a_path_cannot_add_xml_to_the_plist() {
        let spec = ServiceSpec::new(
            Path::new("/opt/bin/praetore-mcp"),
            Path::new("/Users/u/a</string><string>--evil&x>"),
            8787,
            Path::new("/tmp/log"),
        )
        .unwrap();
        let plist = spec.plist();
        assert!(
            plist.contains(
                "<string>/Users/u/a&lt;/string&gt;&lt;string&gt;--evil&amp;x&gt;</string>"
            ),
            "{plist}"
        );
        assert_eq!(plist.matches("<string>").count(), 10, "{plist}");
    }

    #[test]
    fn a_spec_refuses_what_a_plist_cannot_carry() {
        let good = Path::new("/a");
        for (exe, home, port, log) in [
            (Path::new("praetore-mcp"), good, 8787, good),
            (good, Path::new("relative/home"), 8787, good),
            (good, Path::new("/home/with\nnewline"), 8787, good),
            (good, good, 8787, Path::new("log")),
            (good, good, 0, good),
        ] {
            assert!(
                ServiceSpec::new(exe, home, port, log).is_err(),
                "{exe:?} {home:?} {port} {log:?}"
            );
        }
    }

    #[test]
    fn install_writes_the_plist_then_loads_it_and_a_second_install_does_nothing() {
        let agents = tempfile::tempdir().unwrap();
        let launchd = Fake::default();
        let spec = spec(8787);
        assert_eq!(
            plan(agents.path(), &spec, &launchd, &UP),
            Ok(Applied::Installed)
        );
        assert_eq!(
            install(agents.path(), &spec, &launchd, &UP),
            Ok(Applied::Installed)
        );
        assert_eq!(
            fs::read_to_string(plist_file(agents.path())).unwrap(),
            spec.plist()
        );
        assert_eq!(calls(&launchd), ["bootstrap"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(plist_file(agents.path()))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o644, "launchd refuses a writable plist");
        }

        assert_eq!(
            install(agents.path(), &spec, &launchd, &ANSWERING),
            Ok(Applied::Unchanged)
        );
        assert_eq!(calls(&launchd), ["bootstrap"]);
        // Only the plist is in the directory: no temporary file is left.
        let names: Vec<_> = fs::read_dir(agents.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [format!("{LABEL}.plist").as_str()]);
    }

    #[test]
    fn install_with_another_spec_stops_the_old_agent_before_loading_the_new_one() {
        let agents = tempfile::tempdir().unwrap();
        let launchd = Fake::default();
        install(agents.path(), &spec(8787), &launchd, &UP).unwrap();
        let other = spec(9000);
        assert_eq!(on_disk(agents.path(), &other), Ok(OnDisk::Different));
        assert_eq!(
            install(agents.path(), &other, &launchd, &UP),
            Ok(Applied::Replaced)
        );
        assert_eq!(calls(&launchd), ["bootstrap", "bootout", "bootstrap"]);
        assert_eq!(
            fs::read_to_string(plist_file(agents.path())).unwrap(),
            other.plist()
        );
    }

    #[test]
    fn a_current_plist_that_is_not_loaded_is_started_without_rewriting_it() {
        let agents = tempfile::tempdir().unwrap();
        let launchd = Fake::default();
        let spec = spec(8787);
        install(agents.path(), &spec, &launchd, &UP).unwrap();
        *launchd.loaded.borrow_mut() = false;
        let before = fs::metadata(plist_file(agents.path()))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            install(agents.path(), &spec, &launchd, &UP),
            Ok(Applied::Started)
        );
        assert_eq!(calls(&launchd), ["bootstrap", "bootstrap"]);
        let after = fs::metadata(plist_file(agents.path()))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn a_loaded_agent_whose_page_is_silent_is_restarted_not_called_unchanged() {
        let agents = tempfile::tempdir().unwrap();
        let launchd = Fake::default();
        let spec = spec(8787);
        install(agents.path(), &spec, &launchd, &UP).unwrap();
        // Loaded, plist current, and nothing answers (the process ended).
        assert_eq!(
            plan(agents.path(), &spec, &launchd, &UP),
            Ok(Applied::Started)
        );
        assert_eq!(
            install(agents.path(), &spec, &launchd, &UP),
            Ok(Applied::Started)
        );
        assert_eq!(calls(&launchd), ["bootstrap", "bootout", "bootstrap"]);
    }

    #[test]
    fn a_failed_load_leaves_no_plist_to_start_at_the_next_login() {
        let agents = tempfile::tempdir().unwrap();
        let launchd = Fake {
            fail_bootstrap: true,
            ..Fake::default()
        };
        let error = install(agents.path(), &spec(8787), &launchd, &UP).unwrap_err();
        assert!(error.starts_with("bootstrap failed; removed "), "{error}");
        assert_eq!(on_disk(agents.path(), &spec(8787)), Ok(OnDisk::Absent));
        assert_eq!(fs::read_dir(agents.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_port_something_else_answers_on_is_refused_before_anything_is_written() {
        let agents = tempfile::tempdir().unwrap();
        let launchd = Fake::default();
        let busy = FakePage {
            busy: true,
            up: true,
        };
        let error = install(agents.path(), &spec(8787), &launchd, &busy).unwrap_err();
        assert_eq!(
            error,
            "port 8787 on 127.0.0.1 is already in use (a dashboard running in a terminal?); stop it or pick another --port"
        );
        assert!(calls(&launchd).is_empty(), "{:?}", calls(&launchd));
        assert_eq!(fs::read_dir(agents.path()).unwrap().count(), 0);
    }

    #[test]
    fn an_agent_whose_page_never_answers_is_stopped_and_its_plist_removed() {
        let agents = tempfile::tempdir().unwrap();
        let launchd = Fake::default();
        let silent = FakePage {
            busy: false,
            up: false,
        };
        let error = install(agents.path(), &spec(8787), &launchd, &silent).unwrap_err();
        assert!(
            error.starts_with(
                "launchd started the agent but the page did not answer at http://127.0.0.1:8787/"
            ),
            "{error}"
        );
        assert_eq!(calls(&launchd), ["bootstrap", "bootout"]);
        assert!(!*launchd.loaded.borrow());
        assert_eq!(fs::read_dir(agents.path()).unwrap().count(), 0);
    }

    #[test]
    fn uninstall_stops_the_agent_and_removes_the_plist() {
        let agents = tempfile::tempdir().unwrap();
        let launchd = Fake::default();
        assert_eq!(uninstall(agents.path(), &launchd), Ok(false));
        install(agents.path(), &spec(8787), &launchd, &UP).unwrap();
        assert_eq!(uninstall(agents.path(), &launchd), Ok(true));
        assert_eq!(calls(&launchd), ["bootstrap", "bootout"]);
        assert!(!*launchd.loaded.borrow());
        assert_eq!(fs::read_dir(agents.path()).unwrap().count(), 0);
        assert_eq!(uninstall(agents.path(), &launchd), Ok(false));
    }
}
