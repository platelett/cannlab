use crate::*;
use clap::{Parser, Subcommand};
use std::{
    fs,
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::OpenOptionsExt,
};

#[derive(Parser)]
#[command(version)]
struct Cli {
    #[arg(short = 'u', long = "user", default_value = "")]
    account: String,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Api {
        op: String,
    },
    Audit,
    Auth {
        op: String,
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        with_token: bool,
        #[arg(long)]
        from_cli: bool,
        #[arg(long)]
        check: bool,
        #[arg(long)]
        json: bool,
        #[arg(short = 'u', long)]
        user: Option<String>,
        name: Option<String>,
    },
    Key {
        op: String,
        value: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "")]
        accounts: String,
        #[arg(long, default_value = "")]
        instances: String,
        #[arg(long, default_value = "")]
        users: String,
        #[arg(long, default_value = "read")]
        scopes: String,
        #[arg(long, default_value = "720h")]
        ttl: String,
    },
    Port {
        op: String,
        port: Option<u16>,
        args: Vec<String>,
    },
    #[command(external_subcommand)]
    Local(Vec<String>),
}
fn stdin(limit: u64) -> Result<String> {
    let mut s = String::new();
    io::stdin().take(limit + 1).read_to_string(&mut s)?;
    ensure!(s.len() <= limit as usize, "input too long");
    Ok(s)
}
fn private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)?;
    Ok(())
}
fn arg(a: &[String], n: usize) -> Result<&str> {
    a.get(n).map(String::as_str).context("missing argument")
}
fn print(v: Value) {
    println!("{}", serde_json::to_string_pretty(&v).unwrap())
}
pub async fn run() -> Result<()> {
    let cli = Cli::parse();
    let db = Db::init(
        env::var("CANNLAB_DATA")
            .unwrap_or_else(|_| "/auth".into())
            .into(),
    )?;
    let app = App::new(db.clone());
    match cli.cmd {
        Cmd::Api { op } => {
            ensure!(op == "serve", "expected api serve");
            let lock = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(db.0.with_file_name("controller.lock"))?;
            lock.try_lock().context("controller already running")?;
            tokio::select! {r=api::run(app.clone())=>r,r=gateway::listen(app.clone())=>r,r=scheduler::run(app)=>r,_=tokio::signal::ctrl_c()=>Ok(())}
        }
        Cmd::Audit => {
            for row in rows(
                &db.conn()?,
                "SELECT at,actor,action,account,instance,username,result FROM audit ORDER BY id DESC LIMIT 100",
                [],
                |r| {
                    Ok(format!(
                        "{} {} {} {} {} {} {}",
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?
                    ))
                },
            )? {
                println!("{row}")
            }
            Ok(())
        }
        Cmd::Auth {
            op,
            persist,
            with_token,
            from_cli,
            check,
            json,
            user,
            name,
        } => {
            let who = user.or(name).unwrap_or_default();
            match op.as_str() {
                "login" => {
                    if persist {
                        eprintln!(
                            "Token will be stored in the protected SQLite volume, unencrypted."
                        )
                    }
                    let token = if io::stdin().is_terminal() {
                        ensure!(!with_token && !from_cli, "pipe required");
                        rpassword::prompt_password("GitCode Token: ")?
                    } else {
                        stdin(8194)?.trim().to_string()
                    };
                    let cloud = Cloud::new(token.clone())?;
                    let (id, name) = cloud.profile().await?;
                    cloud.list().await?;
                    let tmp = if persist {
                        String::new()
                    } else {
                        format!(".login-{}", random())
                    };
                    if !persist {
                        private(&PathBuf::from("/home/lab").join(&tmp), token.as_bytes())?
                    }
                    db.write(|c|{
 let old:Option<String>=c.query_row("SELECT temp FROM accounts WHERE id=?",[&id],|r|r.get(0)).optional()?;
 c.execute("INSERT INTO accounts VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET login=excluded.login,token=excluded.token,temp=excluded.temp,host=excluded.host",params![id,name,if persist{&token}else{""},tmp,from_cli])?;
 c.execute("INSERT OR REPLACE INTO settings VALUES(1,?)",[&id])?;
 remove_temp(old.unwrap_or_default());Ok(())
 })?;
                    println!("Logged in: {name}")
                }
                "status" | "list" => {
                    let current = db.resolve("").unwrap_or_default();
                    let mut view = vec![];
                    for (id, login, persistent) in rows(
                        &db.conn()?,
                        "SELECT id,login,token!='' FROM accounts ORDER BY login",
                        [],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, bool>(2)?,
                            ))
                        },
                    )? {
                        let state = match app.cloud(&id) {
                            Ok(cl) if check => {
                                if cl.profile().await.is_ok_and(|(i, _)| i == id)
                                    && cl.list().await.is_ok()
                                {
                                    "verified"
                                } else {
                                    "invalid"
                                }
                            }
                            Ok(_) => "loaded",
                            Err(_) => "login-required",
                        };
                        if !json {
                            println!(
                                "{} {login} {state} persistent={persistent}",
                                if id == current { "*" } else { " " }
                            )
                        }
                        view.push(json!({"login":login,"active":id==current,"persistent":persistent,"status":state}));
                    }
                    if json {
                        print(json!(view))
                    } else if view.is_empty() {
                        println!("No accounts")
                    }
                }
                "switch" => {
                    let id = db.resolve(&who)?;
                    db.token(&id)?;
                    db.conn()?
                        .execute("INSERT OR REPLACE INTO settings VALUES(1,?)", [id])?;
                }
                "logout" => {
                    let id = db.resolve(&who)?;
                    db.write(|c|{
 let tmp:String=c.query_row("SELECT temp FROM accounts WHERE id=?",[&id],|r|r.get(0))?;
 let count:i64=c.query_row("SELECT (SELECT count(*) FROM jobs WHERE account=?1 AND finished=0)+(SELECT count(*) FROM power WHERE account=?1)",[&id],|r|r.get(0))?;
 ensure!(count==0,"stop jobs and finish automatic shutdown before logout");
 for (name,accounts) in rows(c,"SELECT name,accounts FROM grants",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?{
 let mut v:Vec<String>=serde_json::from_str(&accounts)?;v.retain(|a|a!=&id);
 if v.is_empty(){c.execute("DELETE FROM grants WHERE name=?",[name])?;}else{c.execute("UPDATE grants SET accounts=? WHERE name=?",params![json!(v).to_string(),name])?;}
 }
 for sql in ["DELETE FROM public_keys WHERE account=?","DELETE FROM ports WHERE account=?","UPDATE users SET enabled=0 WHERE account=?","UPDATE instances SET state='pending' WHERE account=?","UPDATE settings SET active='' WHERE active=?","DELETE FROM accounts WHERE id=?"]{c.execute(sql,[&id])?;}
 remove_temp(tmp);Ok(())
 })?;
                }
                _ => bail!("auth login|status|switch|logout"),
            }
            Ok(())
        }
        Cmd::Key {
            op,
            value,
            name,
            accounts,
            instances,
            users,
            scopes,
            ttl,
        } => {
            match op.as_str() {
                "create" => {
                    let hours = ttl
                        .strip_suffix('h')
                        .context("use hours, e.g. 720h")?
                        .parse::<u64>()?;
                    println!(
                        "{}",
                        db.issue(
                            &name.context("--name")?,
                            &accounts,
                            &instances,
                            &users,
                            &scopes,
                            hours.saturating_mul(3600)
                        )?
                    );
                }
                "list" => {
                    for r in rows(
                        &db.conn()?,
                        "SELECT name,accounts,instances,scopes,users,expires FROM grants",
                        [],
                        |r| {
                            Ok(
                                json!({"name":r.get::<_,String>(0)?,"accounts":r.get::<_,String>(1)?,"instances":r.get::<_,String>(2)?,"scopes":r.get::<_,String>(3)?,"users":r.get::<_,String>(4)?,"expires":r.get::<_,i64>(5)?}),
                            )
                        },
                    )? {
                        println!("{r}")
                    }
                }
                "revoke" => db.revoke(&value.context("name")?)?,
                "help" => println!(
                    "key create --name NAME --accounts LOGIN --instances ID --users USER --scopes read,ssh,jobs,start,stop --ttl 720h"
                ),
                _ => bail!("key create|list|revoke"),
            }
            Ok(())
        }
        Cmd::Port { op, port, args } => {
            let host = env::var("CANNLAB_SSH_HOST").unwrap_or_else(|_| "localhost".into());
            ensure!(
                host.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
                "invalid SSH host"
            );
            match op.as_str() {
                "hostkey" => println!("{}", gateway::host_key(&db)?.public_key().to_openssh()?),
                "bind" => {
                    let port = port.context("port")?;
                    ensure!((2210..=2219).contains(&port), "port range 2210-2219");
                    let a = db.resolve(arg(&args, 0)?)?;
                    let list = app.cloud(&a)?.list().await?;
                    let r = lookup(&list, arg(&args, 1)?)?;
                    db.conn()?.execute("INSERT INTO ports VALUES(?,?,?,?,?) ON CONFLICT(port) DO UPDATE SET name=excluded.name WHERE account=excluded.account AND instance=excluded.instance",params![port,a,text(&r["id"]),manager(r),text(&r["name"])]).context("port or instance already in use").and_then(|n|if n==1{Ok(())}else{bail!("port occupied")})?;
                }
                "unbind" => ensure!(
                    db.conn()?.execute(
                        "DELETE FROM ports WHERE port=? AND instance=?",
                        params![port.context("port")?, arg(&args, 0)?]
                    )? == 1,
                    "id mismatch"
                ),
                "list" | "config" => {
                    for (port, a, id, n, login) in rows(
                        &db.conn()?,
                        "SELECT p.port,p.account,p.instance,p.name,a.login FROM ports p JOIN accounts a ON a.id=p.account",
                        [],
                        |r| {
                            Ok((
                                r.get::<_, u16>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, String>(4)?,
                            ))
                        },
                    )? {
                        if op == "list" {
                            println!("{port} {login} {id} {n}")
                        } else {
                            for u in db.users(&Target::new(&a, &id))? {
                                if u.enabled {
                                    println!(
                                        "Host cannlab-{port}-{}\n    HostName {host}\n    User {}\n    Port {port}\n    ForwardAgent no",
                                        u.name, u.name
                                    )
                                }
                            }
                        }
                    }
                }
                _ => bail!(
                    "port bind PORT ACCOUNT INSTANCE | unbind PORT ID | list | config | hostkey"
                ),
            }
            Ok(())
        }
        Cmd::Local(a) => {
            let op = arg(&a, 0)?;
            let account = db.resolve(&cli.account)?;
            let label: String =
                db.conn()?
                    .query_row("SELECT login FROM accounts WHERE id=?", [&account], |r| {
                        r.get(0)
                    })?;
            let p = Policy {
                name: "local".into(),
                accounts: vec![account.clone()],
                users: vec!["*".into()],
                scopes: strings("read,create,start,stop,delete,exec,ssh,ssh-keys,users,jobs"),
                ..Default::default()
            };
            let local = matches!(op, "user" | "ssh-key");
            let id = if matches!(op, "list" | "create") {
                String::new()
            } else {
                let rows = app.cloud(&account)?.list().await?;
                let r = lookup(&rows, arg(&a, if local { 2 } else { 1 })?)?;
                if op == "admin-ssh" {
                    return admin_ssh(&app.cloud(&account)?, r).await;
                }
                text(&r["id"])
            };
            let (action, b) = match op {
                "user" => ("users", json!({"action":a[1],"user":a.get(3)})),
                "ssh-key" => (
                    "ssh-keys",
                    json!({"action":a[1],"user":arg(&a,3)?,"label":a.get(4),"grant":a.get(5),"public_key":if a[1]=="add"{stdin(16384)?}else{String::new()}}),
                ),
                "create" => (
                    "create",
                    json!({"stage":serde_json::from_str::<Value>(&stdin(1048576)?)?,"apply":a.get(1).is_some_and(|s|s=="--apply")}),
                ),
                "spec" => ("spec", json!({"name":arg(&a,2)?})),
                "delete" => (
                    "delete",
                    json!({"confirm":if a.get(2).is_some_and(|v|v=="--confirm"){arg(&a,3)?}else{""}}),
                ),
                "list" | "show" | "stop" | "start" => (op, json!({})),
                _ => bail!("unsupported operation"),
            };
            print(app.request(&p, &label, &id, action, b).await?);
            Ok(())
        }
    }
}
fn remove_temp(name: String) {
    if name.starts_with(".login-") && !name.contains('/') {
        let _ = fs::remove_file(PathBuf::from("/home/lab").join(name));
    }
}
// Use the same authenticated, host-key checked transport as the scheduler.
// The platform identity never passes through a file or a local TCP listener.
struct Terminal(libc::termios);
impl Terminal {
    fn raw() -> Result<Self> {
        let mut original = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(0, &mut original) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut raw = original;
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self(original))
    }
    fn size() -> (u32, u32) {
        let mut w: libc::winsize = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &mut w) } == 0 && w.ws_col > 0 && w.ws_row > 0
        {
            (w.ws_col.into(), w.ws_row.into())
        } else {
            (80, 24)
        }
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}
async fn admin_ssh(cl: &Cloud, v: &Value) -> Result<()> {
    let remote = tokio::time::timeout(Duration::from_secs(50), link::Remote::dial(cl, v)).await??;
    let mut ch = remote.ssh.channel_open_session().await?;
    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();
    let _terminal = if interactive {
        let (cols, rows) = Terminal::size();
        ch.request_pty(true, "xterm-256color", cols, rows, 0, 0, &[])
            .await?;
        ch.request_shell(true).await?;
        Some(Terminal::raw()?)
    } else {
        ch.exec(true, "/bin/bash -s").await?;
        None
    };
    let mut resize = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    // A blocking terminal read must not hold up runtime shutdown on remote exit.
    std::thread::spawn(move || {
        let mut buf = [0; 16384];
        while let Ok(n) = io::stdin().read(&mut buf) {
            if n == 0 || tx.blocking_send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut eof = false;
    let mut code = None;
    loop {
        tokio::select! {
        _=resize.recv(),if interactive=>{let (cols,rows)=Terminal::size();ch.window_change(cols,rows,0,0).await?;}
        data=rx.recv(),if !eof=>if let Some(b)=data{ch.data(b.as_slice()).await?}else{eof=true;ch.eof().await?},
        msg=ch.wait()=>match msg{
        Some(russh::ChannelMsg::Data{data})=>{let mut out=io::stdout().lock(); out.write_all(&data)?;out.flush()?;}
        Some(russh::ChannelMsg::ExtendedData{data,..})=>io::stderr().write_all(&data)?,
        Some(russh::ChannelMsg::ExitStatus{exit_status})=>code=Some(exit_status),
        Some(russh::ChannelMsg::Failure)=>bail!("instance refused SSH session"),
        Some(russh::ChannelMsg::Close)|None=>break,
        _=>()
        }
        }
    }
    ensure!(code == Some(0), "admin SSH ended with status {code:?}");
    Ok(())
}
