//! Invoked only by the gateway over the platform administrator's SSH channel.
//! Never listens on a network socket. Job files are accessible to root only.
#[cfg(target_os = "linux")]
mod device;
#[cfg(not(target_os = "linux"))]
mod device {
    use super::*;
    pub fn init(_: &[User]) -> Result<()> {
        bail!("Linux required")
    }
    pub fn monitor() -> Result<()> {
        bail!("Linux required")
    }
    pub fn attach(_: &str, _: &User) -> Result<u32> {
        bail!("Linux required")
    }
    pub struct Lease {
        pub gid: u32,
    }
    impl Lease {
        pub fn new(_: &Task) -> Result<Self> {
            bail!("Linux required")
        }
    }
    impl Drop for Lease {
        fn drop(&mut self) {}
    }
}
use anyhow::{Context, Result, bail, ensure};
use cannlab_core::*;
use serde::de::DeserializeOwned;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
fn input<T: DeserializeOwned>() -> Result<T> {
    Ok(serde_json::from_reader(io::stdin().take(4 << 20))?)
}
fn fixed(cmd: &str) -> Command {
    let mut c = Command::new(cmd);
    c.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .current_dir("/");
    c
}
fn run(cmd: &str, args: &[&str]) -> Result<()> {
    ensure!(
        fixed(cmd)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()?
            .success(),
        "{} failed",
        cmd
    );
    Ok(())
}
fn lookup(db: &str, key: &str) -> Result<Option<Vec<String>>> {
    let r = fixed("/usr/bin/getent").args([db, key]).output()?;
    if r.status.code() == Some(2) {
        return Ok(None);
    }
    ensure!(r.status.success(), "identity service unavailable");
    let s = String::from_utf8(r.stdout)?;
    Ok(Some(s.trim_end().split(':').map(String::from).collect()))
}
fn home(u: &User) -> PathBuf {
    PathBuf::from("/home").join(&u.name)
}
fn inspect(u: &User) -> Result<(bool, bool)> {
    u.validate()?;
    let id = u.uid.to_string();
    let a = lookup("passwd", &u.name)?;
    let g = lookup("group", &u.name)?;
    ensure!(
        lookup("passwd", &id)? == a && lookup("group", &id)? == g,
        "UID/GID collision"
    );
    if let Some(v) = &a {
        ensure!(
            v.len() == 7
                && v[2] == id
                && v[3] == id
                && matches!(v[4].as_str(), "cannlab-v3" | "cannlab-v4")
                && Path::new(&v[5]) == home(u),
            "unmanaged user"
        );
        let groups = fixed("/usr/bin/id").args(["-G", &u.name]).output()?;
        ensure!(
            groups.status.success() && String::from_utf8(groups.stdout)?.trim() == id,
            "unexpected groups"
        );
    }
    if let Some(v) = &g {
        ensure!(
            v.len() == 4 && v[2] == id && v[3].is_empty(),
            "group collision"
        )
    }
    match fs::symlink_metadata(home(u)) {
        Ok(m) => ensure!(
            m.is_dir() && m.uid() == u.uid && m.gid() == u.gid,
            "unsafe home"
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok((a.is_some(), g.is_some()))
}
fn root_dir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o077 == 0,
        "unsafe state directory"
    );
    Ok(())
}
fn sync(users: Vec<User>) -> Result<()> {
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/run/cannlab-v4.lock")?;
    lock.lock()?;
    let base = fs::symlink_metadata("/home")?;
    ensure!(base.uid() == 0 && base.is_dir(), "unsafe /home");
    if base.mode() & 0o022 != 0 && base.mode() & 0o1000 == 0 {
        fs::set_permissions(
            "/home",
            fs::Permissions::from_mode((base.mode() & 0o7777) | 0o1000),
        )?
    }
    root_dir(Path::new("/home/.cannlab-v4"))?;
    for u in &users {
        inspect(u)?;
    }
    device::init(&users)?;
    for u in &users {
        let (exists, group) = inspect(u)?;
        if !u.enabled && !exists {
            continue;
        }
        let id = u.uid.to_string();
        let h = home(u);
        let shell = if u.enabled {
            "/bin/bash"
        } else {
            "/usr/sbin/nologin"
        };
        if !group {
            run("/usr/sbin/groupadd", &["-g", &id, &u.name])?
        }
        if !exists {
            run(
                "/usr/sbin/useradd",
                &[
                    "-M",
                    "-N",
                    "-u",
                    &id,
                    "-g",
                    &id,
                    "-d",
                    h.to_str().unwrap(),
                    "-s",
                    shell,
                    "-c",
                    "cannlab-v4",
                    "-p",
                    "!",
                    &u.name,
                ],
            )?
        } else if lookup("passwd", &u.name)?.unwrap()[6] != shell {
            run("/usr/sbin/usermod", &["-s", shell, &u.name])?
        }
        if !h.try_exists()? {
            fs::create_dir(&h)?;
            std::os::unix::fs::chown(&h, Some(u.uid), Some(u.gid))?
        }
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&h)?;
        let meta = dir.metadata()?;
        ensure!(meta.uid() == u.uid && meta.gid() == u.gid, "home mismatch");
        dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        if u.enabled {
            for entry in fs::read_dir("/dev")? {
                let path = entry?.path();
                let name = path.file_name().unwrap().to_string_lossy();
                if name
                    .strip_prefix("davinci")
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                {
                    let ok = as_user(u, "/usr/bin/test")?
                        .arg("-r")
                        .arg(&path)
                        .arg("-a")
                        .arg("-w")
                        .arg(&path)
                        .status()?
                        .success();
                    ensure!(!ok, "NPU isolation failed");
                }
            }
        }
    }
    println!("ready");
    Ok(())
}
#[cfg(target_os = "linux")]
const DRIVER: &str = "/usr/local/Ascend/driver/lib64/common:/usr/local/Ascend/driver/lib64/driver:/usr/local/Ascend/driver/lib64";
fn as_user(u: &User, bin: &str) -> Result<Command> {
    command_as(u, bin, None)
}
fn command_as(u: &User, bin: &str, allocation: Option<u32>) -> Result<Command> {
    ensure!(
        u.enabled && inspect(u)? == (true, true),
        "disabled or missing user"
    );
    ensure!(
        lookup("passwd", &u.name)?.context("missing account")?[6] == "/bin/bash",
        "account locked"
    );
    let mut c = Command::new(bin);
    c.current_dir(home(u)).env_clear().env("HOME",home(u)).env("USER",&u.name).env("LOGNAME",&u.name).env("SHELL","/bin/bash").env("TERM","xterm-256color").env("LANG","C.UTF-8")
 .env("PATH","/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
 .env("LD_LIBRARY_PATH","/usr/local/Ascend/driver/lib64/common:/usr/local/Ascend/driver/lib64/driver:/usr/local/Ascend/driver/lib64");
    if allocation.is_none() {
        c.env(
            "PATH",
            "/run/cannlab-tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
    }
    drop_ids(&mut c, u.uid, u.gid, allocation);
    Ok(c)
}
fn drop_ids(c: &mut Command, uid: u32, gid: u32, allocation: Option<u32>) {
    // The only operations in this hook are async-signal-safe syscalls.
    unsafe {
        c.pre_exec(move || {
            if libc::setgroups(
                allocation.as_slice().len() as _,
                allocation.as_slice().as_ptr(),
            ) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
fn folder(id: &str) -> Result<PathBuf> {
    ensure!(ident(id), "bad job id");
    let root = Path::new("/home/.cannlab-v4");
    root_dir(root)?;
    Ok(root.join(id))
}
fn persist(dir: &Path, r: &Outcome) -> Result<()> {
    let tmp = dir.join("out.tmp");
    fs::write(&tmp, serde_json::to_vec(r)?)?;
    fs::rename(tmp, dir.join("out.json"))?;
    Ok(())
}
fn read_result(dir: &Path) -> Result<Outcome> {
    let mut r: Outcome = serde_json::from_slice(&fs::read(dir.join("out.json"))?)?;
    if let Ok(f) = File::open(dir.join("log")) {
        let mut data = vec![];
        f.take(512 * 1024).read_to_end(&mut data)?;
        r.log = String::from_utf8_lossy(&data).into_owned()
    }
    Ok(r)
}
fn supervise(dir: &Path) -> Result<()> {
    let task: Task = serde_json::from_slice(&fs::read(dir.join("task"))?)?;
    task.validate()?;
    if dir.join("cancel").exists() {
        fs::remove_file(dir.join("script"))?;
        fs::remove_file(dir.join("task"))?;
        persist(
            dir,
            &Outcome {
                state: "CANCELLED".into(),
                started: 0,
                finished: now(),
                code: None,
                log: String::new(),
            },
        )?;
        return Ok(());
    }
    let lease = device::Lease::new(&task)?;
    let mut cmd = command_as(&task.user, "/bin/bash", Some(lease.gid))?;
    let (rx, tx) = std::io::pipe()?;
    let mut child = cmd
        .arg("-s")
        .process_group(0)
        .stdin(File::open(dir.join("script"))?)
        .stdout(tx.try_clone()?)
        .stderr(tx)
        .spawn()?;
    drop(cmd);
    let started = now();
    let at = Instant::now();
    let mut log = File::create(dir.join("log"))?;
    let logger = thread::spawn(move || {
        let mut rx = rx;
        let _ = io::copy(&mut rx.by_ref().take(512 * 1024), &mut log);
        let _ = io::copy(&mut rx, &mut io::sink());
    });
    let mut r = Outcome {
        state: "RUNNING".into(),
        started,
        finished: 0,
        code: None,
        log: String::new(),
    };
    persist(dir, &r)?;
    let group = -(child.id() as i32);
    loop {
        if let Some(code) = child.try_wait()? {
            r.code = code.code();
            r.state = if code.success() {
                "SUCCEEDED"
            } else {
                "FAILED"
            }
            .into();
            break;
        }
        if dir.join("cancel").exists() || at.elapsed().as_secs() >= task.limit {
            r.state = if dir.join("cancel").exists() {
                "CANCELLED"
            } else {
                "TIMEOUT"
            }
            .into();
            unsafe {
                libc::kill(group, libc::SIGTERM);
            }
            thread::sleep(Duration::from_millis(400));
            unsafe {
                libc::kill(group, libc::SIGKILL);
            }
            child.wait()?;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    unsafe {
        libc::kill(group, libc::SIGKILL);
    }
    // Bound the drain even if a detached descendant inherited the pipe.
    for _ in 0..50 {
        if logger.is_finished() {
            let _ = logger.join();
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    drop(lease);
    r.finished = now();
    persist(dir, &r)?;
    fs::remove_file(dir.join("script"))?;
    fs::remove_file(dir.join("task"))?;
    Ok(())
}
fn start(task: Task, interactive: bool) -> Result<()> {
    task.validate()?;
    let dir = folder(&task.id)?;
    match fs::create_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            println!("{}", serde_json::to_string(&read_result(&dir)?)?);
            return Ok(());
        }
        Err(e) => return Err(e.into()),
        _ => (),
    }
    if interactive {
        fs::write(dir.join("interactive"), b"1")?;
    }
    fs::write(dir.join("task"), serde_json::to_vec(&task)?)?;
    fs::write(dir.join("script"), &task.script)?;
    persist(
        &dir,
        &Outcome {
            state: "STARTING".into(),
            started: now(),
            finished: 0,
            code: None,
            log: String::new(),
        },
    )?;
    let mut cmd = Command::new(env::current_exe()?);
    cmd.arg("supervise")
        .arg(&task.id)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear();
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let _child = cmd.spawn()?;
    println!("{}", serde_json::to_string(&read_result(&dir)?)?);
    Ok(())
}
fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if matches!(
        args.first().map(String::as_str),
        Some("version" | "--version")
    ) {
        println!("cannlab-runner {VERSION}");
        return Ok(());
    }
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "runner needs the instance administrator"
    );
    unsafe {
        libc::umask(0o077);
    }
    env::set_current_dir("/")?;
    match args.first().map(String::as_str) {
        Some("sync") => sync(input()?),
        Some("start" | "reserve") => start(input()?, args[0] == "reserve"),
        Some("monitor") => device::monitor(),
        Some("supervise") => {
            let dir = folder(args.get(1).context("missing job")?)?;
            if supervise(&dir).is_err() {
                persist(
                    &dir,
                    &Outcome {
                        state: "FAILED".into(),
                        started: 0,
                        finished: now(),
                        code: None,
                        log: String::new(),
                    },
                )?
            }
            Ok(())
        }
        Some("status" | "cancel") => {
            let dir = folder(args.get(1).context("missing job")?)?;
            if args[0] == "cancel" {
                fs::write(dir.join("cancel"), b"1")?
            }
            println!("{}", serde_json::to_string(&read_result(&dir)?)?);
            Ok(())
        }
        Some("shell" | "exec" | "sftp" | "attach") => {
            let uid = args.get(2).context("uid")?.parse()?;
            let u = User {
                name: args[1].clone(),
                uid,
                gid: uid,
                enabled: true,
            };
            let attach = args[0] == "attach";
            let group = if attach {
                Some(device::attach(
                    args.get(3).context("missing allocation")?,
                    &u,
                )?)
            } else {
                None
            };
            let mut cmd = command_as(
                &u,
                if args[0] == "sftp" {
                    "/usr/lib/openssh/sftp-server"
                } else {
                    "/bin/bash"
                },
                group,
            )?;
            if attach {
                let dir = folder(args.get(3).context("missing allocation")?)?;
                let task: Task = serde_json::from_slice(&fs::read(dir.join("task"))?)?;
                let init = task
                    .script
                    .strip_suffix(&format!("exec sleep {}", task.limit + 10))
                    .context("invalid allocation task")?;
                cmd.arg("-c").arg(format!("{init}exec /bin/bash -i"));
            }
            if args[0] == "shell" {
                if Path::new("/run/cannlab-tools/bashrc").exists() {
                    cmd.args(["--rcfile", "/run/cannlab-tools/bashrc", "-i"]);
                } else {
                    cmd.arg("-l");
                }
            }
            if args[0] == "exec" {
                cmd.arg("-c").arg(args.get(3).context("command")?);
            }
            Err(cmd.exec().into())
        }
        _ => bail!("unsupported runner operation"),
    }
}
