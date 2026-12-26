mod workspace;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use cannlab_core::*;
use clap::{Parser, Subcommand};
use reqwest::Url;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use tokio::time::sleep;

#[derive(Parser)]
#[command(
    version,
    about = "CANNLab | jobs, identities and SSH on an on-demand NPU"
)]
struct Cli {
    #[arg(
        short = 'u',
        long = "user",
        help = "GitCode account (before subcommand)"
    )]
    account: Option<String>,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    /// Create a project configuration for automatic snapshots.
    Init,
    /// Upload changed project files without booting an instance.
    Sync {
        instance: String,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// List or register a pinned package environment.
    Env {
        action: String,
        instance: String,
        name: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        shared: bool,
        #[arg(long, default_value = "environment.toml")]
        file: PathBuf,
    },
    /// Exclusively allocate the NPU and attach a time-limited shell.
    Alloc {
        #[command(flatten)]
        project: workspace::Project,
        instance: String,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, default_value = "30m")]
        time: String,
    },
    /// Extend an automatic boot for a bounded interval.
    Keepalive {
        instance: String,
        #[arg(long)]
        time: String,
    },
    /// Download a job's declared results to a new directory.
    Pull {
        instance: String,
        id: i64,
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Queue the original script and frozen inputs again.
    Rerun {
        instance: String,
        id: i64,
    },
    Auth {
        op: String,
        #[arg(short = 'u', long)]
        user: Option<String>,
        #[arg(long)]
        with_token: bool,
    },
    List,
    Show {
        instance: String,
    },
    Start {
        instance: String,
    },
    Stop {
        instance: String,
    },
    Spec {
        instance: String,
        name: String,
    },
    Create {
        #[arg(long)]
        apply: bool,
    },
    Delete {
        instance: String,
        #[arg(long)]
        confirm: Option<String>,
    },
    User {
        action: String,
        instance: String,
        user: Option<String>,
    },
    SshKey {
        action: String,
        instance: String,
        user: String,
        file_or_label: Option<String>,
        label: Option<String>,
    },
    SshConfig {
        instance: Option<String>,
    },
    Ssh {
        instance: String,
        #[arg(long)]
        user: Option<String>,
        #[arg(last = true)]
        command: Vec<String>,
    },
    Exec {
        instance: String,
        #[arg(long)]
        user: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Queue a script, even while the instance is stopped.
    Submit {
        #[command(flatten)]
        project: workspace::Project,
        instance: String,
        script: PathBuf,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, default_value = "1h")]
        time: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Queue argv and follow its output until completion.
    Run {
        #[command(flatten)]
        project: workspace::Project,
        instance: String,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, default_value = "1h")]
        time: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Queue {
        instance: String,
    },
    History {
        instance: String,
    },
    Usage {
        instance: String,
    },
    Logs {
        instance: String,
        id: i64,
        #[arg(short = 'f', long)]
        follow: bool,
    },
    Cancel {
        instance: String,
        id: i64,
    },
}
impl Cmd {
    fn target(&self) -> Option<&str> {
        match self {
            Self::Init | Self::Auth { .. } | Self::List | Self::Create { .. } => None,
            Self::SshConfig { instance } => instance.as_deref(),
            Self::Alloc { instance, .. }
            | Self::Sync { instance, .. }
            | Self::Env { instance, .. }
            | Self::Pull { instance, .. }
            | Self::Rerun { instance, .. }
            | Self::Keepalive { instance, .. }
            | Self::Show { instance }
            | Self::Start { instance }
            | Self::Stop { instance }
            | Self::User { instance, .. }
            | Self::Spec { instance, .. }
            | Self::Delete { instance, .. }
            | Self::SshKey { instance, .. }
            | Self::Ssh { instance, .. }
            | Self::Exec { instance, .. }
            | Self::Submit { instance, .. }
            | Self::Run { instance, .. }
            | Self::Queue { instance }
            | Self::History { instance }
            | Self::Usage { instance }
            | Self::Logs { instance, .. }
            | Self::Cancel { instance, .. } => Some(instance),
        }
    }
}
struct Client {
    base: String,
    host: String,
    http: reqwest::Client,
    key: String,
}
fn host_ok(s: &str) -> bool {
    !s.is_empty()
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}
fn home() -> Result<PathBuf> {
    Ok(env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .context("no user home")?
        .into())
}
fn endpoints(raw: &str, ssh: Option<String>) -> Result<(String, String)> {
    let u = Url::parse(raw)?;
    let name = u.host_str().context("missing API hostname")?;
    let host = ssh.unwrap_or_else(|| name.into());
    ensure!(
        u.scheme() == "https"
            && u.path() == "/"
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
            && host_ok(name)
            && host_ok(&host)
            && u.port() != Some(0),
        "CANNLAB_API_URL must be an HTTPS origin"
    );
    Ok((format!("{}v1/accounts", u), host))
}
fn read_limited(r: impl Read, n: usize) -> Result<String> {
    let mut s = String::new();
    r.take(n as u64 + 1).read_to_string(&mut s)?;
    ensure!(s.len() <= n, "file too large");
    Ok(s)
}
fn save(p: &Path, v: &str) -> Result<()> {
    let dir = p.parent().context("invalid config path")?;
    fs::create_dir_all(dir)?;
    let temp = p.with_extension(format!("new-{}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&temp)?;
    f.write_all(v.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(temp, p)?;
    Ok(())
}
fn txt(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn safe(v: &Value) -> String {
    txt(v).chars().filter(|x| !x.is_control()).collect()
}
fn output(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap())
}
fn public(file: &Path) -> Result<(String, String)> {
    ensure!(
        file.extension().is_some_and(|x| x == "pub") && file.is_file(),
        "provide a .pub file"
    );
    let raw = read_limited(fs::File::open(file)?, 16384)?;
    ensure!(
        raw.trim().lines().count() == 1,
        "expected a single public key"
    );
    let mut parts = raw.split_whitespace();
    let kind = parts.next().context("key type")?;
    ensure!(
        kind.starts_with("ssh-") || kind.starts_with("ecdsa-") || kind.starts_with("sk-"),
        "invalid type"
    );
    let key = parts.next().context("public key")?;
    let fp = base64::engine::general_purpose::STANDARD_NO_PAD
        .encode(Sha256::digest(STANDARD.decode(key)?));
    Ok((format!("{kind} {key}"), format!("SHA256:{fp}")))
}
fn choose(v: &Value, u: Option<String>) -> Result<String> {
    if let Some(n) = u {
        ensure!(login(&n), "invalid user");
        return Ok(n);
    }
    let names = v["users"].as_array().context("specify --user")?;
    ensure!(names.len() == 1, "specify --user");
    choose(v, Some(txt(&names[0]).into()))
}
impl Client {
    async fn call(&self, path: &str, body: Option<Value>) -> Result<Value> {
        ensure!(
            self.key.len() == 46 && self.key.starts_with("cl_"),
            "expected a gateway API Key"
        );
        let url = format!("{}{path}", self.base);
        let req = match body {
            None => self.http.get(url),
            Some(Value::Null) => self.http.post(url),
            Some(v) => self.http.post(url).json(&v),
        };
        let res = req.bearer_auth(&self.key).send().await?;
        let status = res.status();
        let val: Value = res.json().await.context("invalid gateway response")?;
        ensure!(
            status.is_success(),
            "HTTP {status}: {}",
            safe(&val["error"])
        );
        Ok(val)
    }
    async fn follow(&self, path: &str, id: i64, follow: bool, as_json: bool) -> Result<i32> {
        let mut shown = String::new();
        loop {
            let r = self
                .call(path, Some(json!({"action":"logs","id":id})))
                .await?;
            if !as_json {
                let log = txt(&r["log"]);
                let tail = log.strip_prefix(shown.as_str()).unwrap_or(log);
                print!("{tail}");
                io::stdout().flush()?;
                shown = log.to_string();
            }
            let state = txt(&r["state"]);
            let pending = matches!(state, "QUEUED" | "RUNNING" | "DISPATCHING" | "UNKNOWN");
            if !follow || !pending {
                if as_json {
                    output(&r)
                } else {
                    eprintln!("job {id} · {state}")
                }
                return Ok(if !follow || state == "SUCCEEDED" {
                    0
                } else {
                    r["code"].as_i64().filter(|x| *x > 0).unwrap_or(1) as i32
                });
            }
            sleep(Duration::from_secs(3)).await;
        }
    }
    fn config(&self, v: &Value) -> Result<()> {
        if let (Some(port), Some(us)) = (v["ssh_port"].as_u64(), v["users"].as_array()) {
            ensure!((2210..=2219).contains(&port), "invalid port");
            for u in us {
                let user = txt(u);
                ensure!(login(user), "invalid user");
                println!(
                    "Host cannlab-{port}-{user}\n    HostName {}\n    Port {port}\n    User {user}\n    ForwardAgent no\n",
                    self.host
                )
            }
        }
        Ok(())
    }
    async fn ssh(
        &self,
        path: &str,
        v: &Value,
        u: String,
        args: Vec<String>,
        allocation: Option<i64>,
    ) -> Result<i32> {
        let port = v["ssh_port"]
            .as_u64()
            .context("no authorized SSH mapping")?;
        ensure!(
            (2210..=2219).contains(&port)
                && v["users"].as_array().is_some_and(|a| a.contains(&json!(u))),
            "SSH user not registered"
        );
        let keys = self
            .call(
                &format!("{path}/ssh-keys"),
                Some(json!({"action":"list","user":u})),
            )
            .await?;
        let mut files = vec![];
        if let Ok(f) = env::var("CANNLAB_IDENTITY_FILE") {
            files.push(f.trim_end_matches(".pub").to_owned())
        } else {
            for n in ["id_ed25519", "id_rsa", "id_ecdsa", "id_ed25519_sk"] {
                files.push(home()?.join(".ssh").join(n).display().to_string())
            }
            for host in [format!("cannlab-{port}-{u}"), self.host.clone()] {
                if let Ok(out) = Command::new("ssh").args(["-G", &host]).output() {
                    for l in String::from_utf8_lossy(&out.stdout).lines() {
                        if let Some(f) = l.strip_prefix("identityfile ") {
                            files.push(f.replacen("~/", &format!("{}/", home()?.display()), 1))
                        }
                    }
                }
            }
        }
        let mut cmd = Command::new("ssh");
        cmd.args([
            "-F",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ControlPath=none",
            "-p",
            &port.to_string(),
        ]);
        let mut chosen = vec![];
        for f in files {
            let pf = format!("{f}.pub");
            if let Ok((_, fp)) = public(Path::new(&pf))
                && keys
                    .as_array()
                    .is_some_and(|k| k.iter().any(|r| r["fingerprint"] == fp))
                && !chosen.contains(&fp)
            {
                chosen.push(fp);
                cmd.arg("-i")
                    .arg(if Path::new(&f).is_file() { &f } else { &pf });
            }
        }
        ensure!(
            !chosen.is_empty(),
            "no matching public key; check CANNLAB_IDENTITY_FILE"
        );
        if allocation.is_some() {
            cmd.arg("-tt");
        }
        cmd.arg(format!("{u}@{}", self.host));
        if let Some(id) = allocation {
            cmd.arg(format!("cannlab-alloc {id}"));
        }
        if !args.is_empty() {
            cmd.arg(argv(&args));
        }
        Ok(cmd.status()?.code().unwrap_or(1))
    }
}
fn list(rows: &[Value], json: bool) {
    if json {
        output(&Value::Array(rows.to_vec()));
        return;
    }
    println!(
        "{:<33} {:<18} {:<12} {:<7} USERS",
        "ID", "NAME", "STATE", "SSH"
    );
    for v in rows {
        let names = v["users"]
            .as_array()
            .map(|x| x.iter().map(safe).collect::<Vec<_>>().join(","))
            .unwrap_or_default();
        println!(
            "{:<33} {:<18} {:<12} {:<7} {}   {}",
            safe(&v["id"]),
            safe(&v["name"]),
            safe(&v["status"]),
            v["ssh_port"]
                .as_u64()
                .map(|p| p.to_string())
                .unwrap_or("-".into()),
            names,
            safe(&v["desc"])
        )
    }
}
async fn run() -> Result<i32> {
    let opt = Cli::parse();
    if matches!(opt.cmd, Cmd::Init) {
        workspace::init()?;
        return Ok(0);
    }
    let (base, host) = endpoints(
        &env::var("CANNLAB_API_URL").context("set CANNLAB_API_URL=https://gateway.example.com")?,
        env::var("CANNLAB_SSH_HOST").ok(),
    )?;
    let file = env::var_os("CANNLAB_KEY_FILE")
        .map(PathBuf::from)
        .unwrap_or(
            home()?
                .join(".config/cannlab-remote")
                .join(&format!("{:x}", Sha256::digest(base.as_bytes()))[..32])
                .join("client.key"),
        );
    let selected = PathBuf::from(format!("{}.account", file.display()));
    if matches!(&opt.cmd,Cmd::Auth{op,..} if op=="logout") {
        for p in [&file, &selected] {
            if p.exists() {
                fs::remove_file(p)?
            }
        }
        return Ok(0);
    }
    let key = if let Cmd::Auth { op, with_token, .. } = &opt.cmd
        && op == "login"
    {
        if io::stdin().is_terminal() {
            ensure!(!with_token, "pipe required");
            rpassword::prompt_password("Gateway API Key: ")?
        } else {
            read_limited(io::stdin(), 256)?.trim().into()
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                fs::metadata(&file)
                    .context("run cannlab auth login")?
                    .permissions()
                    .mode()
                    & 0o077
                    == 0,
                "API Key file must be private"
            )
        }
        fs::read_to_string(&file)
            .context("run cannlab auth login")?
            .trim()
            .into()
    };
    let c = Client {
        base,
        host,
        key,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(110))
            .build()?,
    };
    let mut info = c.call("", None).await?;
    let accounts = info["accounts"]
        .as_array()
        .context("missing account grants")?;
    let mut a = opt
        .account
        .or_else(|| {
            fs::read_to_string(&selected)
                .ok()
                .map(|s| s.trim().to_owned())
        })
        .unwrap_or_default();
    if a.is_empty() && accounts.len() == 1 {
        a = txt(&accounts[0]).into()
    }
    if let Cmd::Auth { op, user, .. } = opt.cmd {
        match op.as_str() {
            "login" => {
                save(&file, &c.key)?;
                if !accounts.contains(&json!(a)) {
                    a = if accounts.len() == 1 {
                        txt(&accounts[0]).into()
                    } else {
                        String::new()
                    }
                };
                save(&selected, &a)?
            }
            "status" => (),
            "switch" => {
                a = user.context("specify -u account")?;
                ensure!(accounts.contains(&json!(a)), "not authorized");
                save(&selected, &a)?
            }
            _ => bail!("auth login|status|switch|logout"),
        }
        info["active"] = json!(a);
        output(&info);
        return Ok(0);
    }
    ensure!(
        accounts.contains(&json!(a)) && host_ok(&a),
        "choose an authorized account with -u"
    );
    let root = format!("/{a}/instances");
    if let Cmd::Create { apply } = opt.cmd {
        let spec: Value = serde_json::from_str(&read_limited(io::stdin(), 1048576)?)?;
        output(
            &c.call(&root, Some(json!({"stage":spec,"apply":apply})))
                .await?,
        );
        return Ok(0);
    }
    let items = c.call(&root, None).await?;
    let rows = items.as_array().context("invalid inventory")?;
    let Some(s) = opt.cmd.target() else {
        if matches!(opt.cmd, Cmd::SshConfig { .. }) {
            for v in rows {
                c.config(v)?
            }
        } else {
            list(rows, opt.json)
        }
        return Ok(0);
    };
    let found = rows
        .iter()
        .filter(|v| v["id"] == s || txt(&v["name"]).eq_ignore_ascii_case(s))
        .collect::<Vec<_>>();
    ensure!(found.len() == 1, "instance not found or ambiguous");
    let v = found[0];
    let id = txt(&v["id"]);
    ensure!(ident(id), "invalid instance id");
    let path = format!("{root}/{id}");
    let jobs = format!("{path}/jobs");
    let (suffix, b) = match opt.cmd {
        Cmd::Show { .. } => {
            list(std::slice::from_ref(v), opt.json);
            return Ok(0);
        }
        Cmd::SshConfig { .. } => {
            c.config(v)?;
            return Ok(0);
        }
        Cmd::Start { .. } | Cmd::Stop { .. } => {
            let (op, goal) = if matches!(opt.cmd, Cmd::Start { .. }) {
                ("start", "RUNNING")
            } else {
                ("stop", "STOPPED")
            };
            c.call(&format!("{path}/{op}"), Some(Value::Null)).await?;
            for _ in 0..60 {
                let cur = c.call(&path, None).await?;
                if cur["status"] == goal {
                    list(&[cur], opt.json);
                    return Ok(0);
                }
                ensure!(
                    !matches!(txt(&cur["status"]), "FAILED" | "EXCEPTION"),
                    "power operation failed"
                );
                sleep(Duration::from_secs(5)).await
            }
            bail!("timeout, check instance status")
        }
        Cmd::User { action, user, .. } => ("users", json!({"action":action,"user":user})),
        Cmd::Spec { name, .. } => ("spec", json!({"name":name})),
        Cmd::Delete { confirm, .. } => ("delete", json!({"confirm":confirm})),
        Cmd::SshKey {
            action,
            user,
            file_or_label,
            label,
            ..
        } => {
            let mut r = json!({"action":action,"user":user});
            match action.as_str() {
                "add" => {
                    let file = PathBuf::from(file_or_label.context("missing .pub path")?);
                    let (pubkey, _) = public(&file)?;
                    r["public_key"] = json!(pubkey);
                    r["label"] =
                        json!(label.or_else(|| file.file_stem()?.to_str().map(String::from)))
                }
                "remove" => r["label"] = json!(file_or_label.context("missing label")?),
                "list" => (),
                _ => bail!("invalid SSH key action"),
            }
            ("ssh-keys", r)
        }
        Cmd::Ssh { user, command, .. } => {
            return c.ssh(&path, v, choose(v, user)?, command, None).await;
        }
        Cmd::Exec { user, command, .. } => {
            let r = c
                .call(
                    &format!("{path}/exec"),
                    Some(json!({"user":choose(v,user)?,"argv":command})),
                )
                .await?;
            if opt.json {
                output(&r)
            } else {
                print!("{}", txt(&r["stdout"]));
                eprint!("{}", txt(&r["stderr"]));
                if r["truncated"] == true {
                    eprintln!("output truncated")
                }
            }
            return Ok(r["exit"].as_i64().unwrap_or(1) as i32);
        }
        Cmd::Pull { to, id, .. } => {
            workspace::pull(&c, &jobs, id, to).await?;
            return Ok(0);
        }
        Cmd::Rerun { id, .. } => ("jobs", json!({"action":"rerun","id":id})),
        Cmd::Keepalive { time, .. } => ("jobs", json!({"action":"keepalive","id":seconds(&time)?})),
        Cmd::Env {
            action,
            name,
            user,
            shared,
            file,
            ..
        } => {
            let u = choose(v, user)?;
            let definition = match action.as_str() {
                "create" => workspace::environment(&file)?,
                "list" | "remove" => Value::Null,
                _ => bail!("expected create, list or remove"),
            };
            (
                "jobs",
                json!({"action":format!("env-{action}"),"user":u,"name":name,"shared":shared,"definition":definition}),
            )
        }
        Cmd::Sync {
            user, workspace, ..
        } => {
            let project = workspace::Project {
                workspace: Some(workspace),
                ..Default::default()
            };
            output(&project.stage(&c, &jobs, &choose(v, user)?).await?);
            return Ok(0);
        }
        Cmd::Alloc {
            time,
            user,
            project,
            ..
        } => {
            let u = choose(v, user)?;
            let spec = project.stage(&c, &jobs, &u).await?;
            let job=c.call(&jobs,Some(json!({"action":"submit","project":spec,"interactive":true,"name":"interactive","user":u,"limit":seconds(&time)?}))).await?;
            let id = job["id"].as_i64().context("missing id")?;
            eprintln!(
                "allocation {id} queued; cancel with cannlab cancel {} {id}",
                txt(&v["name"])
            );
            let wait = async {
                loop {
                    let r = c
                        .call(&jobs, Some(json!({"action":"logs","id":id})))
                        .await?;
                    match txt(&r["state"]) {
                        "RUNNING" => break,
                        "QUEUED" | "DISPATCHING" | "UNKNOWN" => sleep(Duration::from_secs(2)).await,
                        state => bail!("allocation ended: {state}"),
                    }
                }
                c.ssh(&path, v, u, vec![], Some(id)).await
            };
            let status = tokio::select! {r=wait=>r,_=tokio::signal::ctrl_c()=>Ok(130)};
            let _ = c
                .call(&jobs, Some(json!({"action":"cancel","id":id})))
                .await;
            return status;
        }
        Cmd::Submit {
            project,
            script,
            user,
            time,
            name,
            ..
        } => {
            let data = read_limited(fs::File::open(&script)?, MAX_SCRIPT)?;
            let u = choose(v, user)?;
            let spec = project.stage(&c, &jobs, &u).await?;
            (
                "jobs",
                json!({"action":"submit","script":data,"project":spec,"limit":seconds(&time)?,"user":u,"name":name.or_else(||script.file_name()?.to_str().map(String::from))}),
            )
        }
        Cmd::Run {
            project,
            command,
            user,
            time,
            ..
        } => {
            let u = choose(v, user)?;
            let spec = project.stage(&c, &jobs, &u).await?;
            let job=c.call(&jobs,Some(json!({"action":"submit","project":spec,"user":u,"limit":seconds(&time)?,"script":format!("exec {}\n",argv(&command)),"name":command[0]}))).await?;
            let id = job["id"].as_i64().context("missing job id")?;
            eprintln!("job {id}");
            return c.follow(&jobs, id, true, opt.json).await;
        }
        Cmd::Logs { id, follow, .. } => return c.follow(&jobs, id, follow, opt.json).await,
        Cmd::Cancel { id, .. } => ("jobs", json!({"action":"cancel","id":id})),
        Cmd::Queue { .. } => ("jobs", json!({"action":"queue"})),
        Cmd::History { .. } => ("jobs", json!({"action":"history"})),
        Cmd::Usage { .. } => ("jobs", json!({"action":"usage"})),
        _ => bail!("unknown command"),
    };
    let r = c.call(&format!("{path}/{suffix}"), Some(b)).await?;
    if suffix == "jobs"
        && r.is_array()
        && r.as_array()
            .is_some_and(|rows| rows.first().is_none_or(|i| i["state"].is_string()))
        && !opt.json
    {
        println!("POS   ID     USER        STATE           TIME LIMIT  NAME");
        for j in r.as_array().unwrap() {
            println!(
                "{:<5} {:<6} {:<11} {:<15} {:>6}s     {}",
                j["position"]
                    .as_i64()
                    .map(|n| n.to_string())
                    .unwrap_or("-".into()),
                j["id"]
                    .as_i64()
                    .map(|n| n.to_string())
                    .unwrap_or("-".into()),
                safe(&j["user"]),
                if j["state"] == "QUEUED" && j["retry_at"].as_i64().unwrap_or_default() > now() {
                    "CAPACITY".to_owned()
                } else {
                    safe(&j["state"])
                },
                j["limit"],
                safe(&j["name"])
            )
        }
    } else {
        output(&r)
    }
    Ok(0)
}
#[tokio::main]
async fn main() {
    match run().await {
        Ok(n) => std::process::exit(n),
        Err(e) => {
            eprintln!("cannlab: {e}");
            std::process::exit(1)
        }
    }
}
