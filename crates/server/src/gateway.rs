use crate::*;
use link::Remote;
use russh::{
    Channel, ChannelId, ChannelMsg as M,
    keys::{self, PrivateKey},
    server::{self, Auth, ChannelOpenHandle, Session},
};
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
use tokio::{
    net::TcpListener,
    sync::Semaphore,
    task::JoinHandle,
    time::{sleep, timeout},
};

pub fn host_key(db: &Db) -> Result<PrivateKey> {
    let path = db.0.with_file_name("gateway_ed25519");
    if !path.exists() {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("OS randomness");
        let key = PrivateKey::new(
            keys::ssh_key::private::KeypairData::Ed25519(
                keys::ssh_key::private::Ed25519Keypair::from_seed(&seed),
            ),
            "cannlab gateway",
        )?;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(key.to_openssh(keys::ssh_key::LineEnding::LF)?.as_bytes())?;
        f.sync_all()?;
    }
    Ok(keys::load_secret_key(path, None)?)
}
#[derive(Clone, PartialEq)]
struct Access {
    t: Target,
    user: User,
    serial: String,
    fp: String,
}
fn access(db: &Db, port: u16, n: &str, fp: &str) -> Result<Access> {
    ensure!(login(n), "reserved");
    let c = db.conn()?;
    let x=c.query_row("SELECT p.account,p.instance,u.uid,u.gid,k.serial FROM ports p JOIN users u USING(account,instance) JOIN public_keys k USING(account,instance) JOIN instances i USING(account,instance) JOIN accounts a ON p.account=a.id WHERE p.port=? AND u.name=? AND u.enabled=1 AND p.manager!=u.name AND k.username=u.name AND k.fp=? AND i.state='ready'",params![port,n,fp],|r|Ok(Access{t:Target{account:r.get(0)?,id:r.get(1)?},user:User{name:n.into(),uid:r.get(2)?,gid:r.get(3)?,enabled:true},serial:r.get(4)?,fp:fp.into()}))?;
    x.user.validate()?;
    let digests = rows(
        &c,
        "SELECT digest FROM bindings WHERE serial=?",
        [&x.serial],
        |r| r.get::<_, String>(0),
    )?;
    ensure!(
        digests.iter().any(|d| db
            .grant(d)
            .is_ok_and(|p| p.scope("ssh") && p.target(&x.t) && p.user(n))),
        "no SSH grant"
    );
    Ok(x)
}
struct Front {
    app: App,
    port: u16,
    access: Option<Access>,
    up: Option<Arc<Remote>>,
    activity: Option<Activity>,
    watch: Option<JoinHandle<()>>,
}
impl Drop for Front {
    fn drop(&mut self) {
        if let Some(w) = self.watch.take() {
            w.abort()
        }
    }
}
impl Front {
    async fn upstream(&mut self) -> Result<(Arc<Remote>, User)> {
        let a = self.access.as_ref().context("authentication required")?;
        if let Some(up) = &self.up {
            return Ok((up.clone(), a.user.clone()));
        }
        let cl = self.app.cloud(&a.t.account)?;
        let rows = cl.list().await?;
        let v = rows
            .iter()
            .find(|v| text(&v["id"]) == a.t.id)
            .context("missing instance")?;
        let up = Arc::new(self.app.ready(&a.t, v).await?);
        ensure!(
            access(&self.app.db, self.port, &a.user.name, &a.fp)?.eq(a),
            "authorization changed"
        );
        self.up = Some(up.clone());
        Ok((up, a.user.clone()))
    }
}
struct Attachment(Db, i64);
impl Drop for Attachment {
    fn drop(&mut self) {
        if let Ok(c) = self.0.conn() {
            let _ = c.execute(
                "UPDATE jobs SET cancel=1 WHERE id=? AND finished=0",
                [self.1],
            );
        }
    }
}
fn attach(db: &Db, a: &Access, id: i64) -> Result<(Attachment, String)> {
    let current = access_for_serial(db, a)?;
    let run=db.write(|c|{
 let run:String=c.query_row("SELECT run_id FROM jobs JOIN job_specs USING(id) WHERE id=? AND interactive=1 AND attached=0 AND cancel=0 AND state='RUNNING' AND authority=? AND account=? AND instance=? AND username=?",params![id,current.digest,a.t.account,a.t.id,a.user.name],|r|r.get(0)).context("allocation unavailable")?;
 c.execute("UPDATE job_specs SET attached=1 WHERE id=?",[id])?;
 audit(c,&current.name,"alloc.attach",&a.t,&a.user.name,&id.to_string())?;
 Ok(run)
 })?;
    Ok((Attachment(db.clone(), id), run))
}
fn access_for_serial(db: &Db, a: &Access) -> Result<Policy> {
    let digest: String = db.conn()?.query_row(
        "SELECT digest FROM bindings WHERE serial=?",
        [&a.serial],
        |r| r.get(0),
    )?;
    let p = db.grant(&digest)?;
    ensure!(
        p.scope("jobs") && p.scope("ssh") && p.target(&a.t) && p.user(&a.user.name),
        "forbidden"
    );
    Ok(p)
}
async fn relay(
    mut down: Channel<server::Msg>,
    mut up: Channel<russh::client::Msg>,
    runner: Arc<Remote>,
    a: Access,
    app: App,
) -> Result<()> {
    let u = &a.user;
    let mut allocation = None::<Attachment>;
    let mut clock = tokio::time::interval(Duration::from_secs(3));
    let mut terminal = false;
    let mut warned = false;
    let mut launched = false;
    loop {
        tokio::select! {
        _=clock.tick(),if terminal||allocation.is_some()=>{
            if let Some(ref job)=allocation{
                let running:bool=app.db.conn()?.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE id=? AND state='RUNNING' AND cancel=0 AND finished=0)",[job.1],|r|r.get(0))?;
                if !running{let _=down.close().await;let _=up.close().await;break}
            }else if terminal{
                let idle:Option<i64>=app.db.conn()?.query_row("SELECT idle FROM power p WHERE account=? AND instance=? AND idle>0 AND phase='ON' AND NOT EXISTS(SELECT 1 FROM extensions e WHERE e.account=p.account AND e.instance=p.instance AND until_at>?)",params![a.t.account,a.t.id,now()],|r|r.get(0)).optional()?;
                if let Some(start)=idle{
                    let left=app.idle-(now()-start);
                    if left<=60&&!warned{
                        down.data_bytes(format!("\r\n[CANNLab] Automatic shutdown in {}s. Save your work.\r\n",left.max(0)).into_bytes()).await?;warned=true
                    }
                }else{warned=false}
            }
        }
        msg=down.wait()=>match msg{
        Some(M::Data{data})=>up.data_bytes(data).await?,
        Some(M::Eof)=>up.eof().await?,
        Some(M::RequestPty{term,col_width,row_height,pix_width,pix_height,terminal_modes,..}) if !launched=>{
        terminal=true; let term=if ident(&term){&term}else{"xterm-256color"};
        up.request_pty(false,term,col_width,row_height,pix_width,pix_height,&terminal_modes).await?
        }
        Some(M::WindowChange{col_width,row_height,pix_width,pix_height})=>up.window_change(col_width,row_height,pix_width,pix_height).await?,
        Some(M::Exec{command,..}) if !launched=>{launched=true;
        let cmd=std::str::from_utf8(&command)?;
        let remote=if let Some(n)=cmd.strip_prefix("cannlab-alloc "){
           ensure!(terminal,"allocation requires PTY");
           let (lease,run)=attach(&app.db,&a,n.parse()?)?;
           allocation=Some(lease);
           runner.command(u,"attach",&run)?
        }else{runner.command(u,"exec",cmd)?};
        up.exec(true,remote).await?;}
        Some(M::RequestShell{..}) if !launched=>{launched=true;up.exec(true,runner.command(u,"shell","")?).await?;}
        Some(M::RequestSubsystem{name,..}) if !launched&&name=="sftp"=>{launched=true;up.exec(true,runner.command(u,"sftp","")?).await?;}
        Some(M::Signal{signal}) if launched=>up.signal(signal).await?,
        Some(M::Close)|None=>{let _=up.close().await;break}
        _=>()
        },
        msg=up.wait()=>match msg{
        Some(M::Data{data})=>down.data_bytes(data).await?,
        Some(M::ExtendedData{ext,data})=>down.extended_data_bytes(ext,data).await?,
        Some(M::Eof)=>down.eof().await?,
        Some(M::ExitStatus{exit_status})=>down.exit_status(exit_status).await?,
        Some(M::Failure)=>{let _=down.exit_status(255).await;let _=down.close().await;break}
        Some(M::Close)|None=>{let _=down.close().await;break}
        _=>()
        }}
    }
    Ok(())
}
impl server::Handler for Front {
    type Error = anyhow::Error;
    async fn auth_publickey_offered(
        &mut self,
        n: &str,
        k: server::PublicKeyOffer<'_>,
    ) -> Result<Auth> {
        let fp = k.public_key.fingerprint(keys::HashAlg::Sha256).to_string();
        Ok(if access(&self.app.db, self.port, n, &fp).is_ok() {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
    async fn auth_publickey(&mut self, n: &str, k: server::VerifiedPublicKey<'_>) -> Result<Auth> {
        let fp = k.public_key.fingerprint(keys::HashAlg::Sha256).to_string();
        let Ok(a) = access(&self.app.db, self.port, n, &fp) else {
            return Ok(Auth::reject());
        };
        let Ok(guard) = self.app.enter(&a.t) else {
            return Ok(Auth::reject());
        };
        self.activity = Some(guard);
        self.access = Some(a);
        Ok(Auth::Accept)
    }
    async fn auth_succeeded(&mut self, s: &mut Session) -> Result<()> {
        let a = self.access.clone().context("unregistered identity")?;
        let (port, db, h) = (self.port, self.app.db.clone(), s.handle());
        audit(&db.conn()?, &a.fp, "ssh.open", &a.t, &a.user.name, "ok")?;
        self.watch = Some(tokio::spawn(async move {
            for _ in 0..8640 {
                sleep(Duration::from_secs(5)).await;
                if access(&db, port, &a.user.name, &a.fp).ok().as_ref() != Some(&a) {
                    break;
                }
            }
            let _ = h
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "session expired".into(),
                    "en".into(),
                )
                .await;
        }));
        Ok(())
    }
    async fn channel_open_session(
        &mut self,
        ch: Channel<server::Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<()> {
        let (up, _) = self.upstream().await?;
        let app = self.app.clone();
        let access = self.access.clone().context("unauthorized")?;
        let remote = up.ssh.channel_open_session().await?;
        reply.accept().await;
        tokio::spawn(async move {
            if let Err(e) = relay(ch, remote, up, access, app).await {
                eprintln!("session ended: {e}");
            }
        });
        Ok(())
    }
    async fn channel_open_direct_tcpip(
        &mut self,
        ch: Channel<server::Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<()> {
        if !matches!(host, "127.0.0.1" | "localhost" | "::1") || !(1..=65535).contains(&port) {
            return Ok(());
        }
        let (up, _) = self.upstream().await?;
        let Ok(remote) = up
            .ssh
            .channel_open_direct_tcpip(host, port, "127.0.0.1", 0)
            .await
        else {
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut ch.into_stream(), &mut remote.into_stream())
                .await;
        });
        Ok(())
    }
    async fn shell_request(&mut self, id: ChannelId, s: &mut Session) -> Result<()> {
        Ok(s.channel_success(id)?)
    }
    async fn exec_request(&mut self, id: ChannelId, _: &[u8], s: &mut Session) -> Result<()> {
        Ok(s.channel_success(id)?)
    }
    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        s: &mut Session,
    ) -> Result<()> {
        if name == "sftp" {
            s.channel_success(id)?
        } else {
            s.channel_failure(id)?
        }
        Ok(())
    }
    async fn pty_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        s: &mut Session,
    ) -> Result<()> {
        Ok(s.channel_success(id)?)
    }
    async fn env_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: &str,
        s: &mut Session,
    ) -> Result<()> {
        Ok(s.channel_failure(id)?)
    }
}
pub async fn listen(app: App) -> Result<()> {
    let mut cfg = server::Config::default();
    cfg.keys = vec![host_key(&app.db)?];
    cfg.auth_rejection_time = Duration::from_millis(500);
    cfg.inactivity_timeout = Some(Duration::from_secs(3600));
    cfg.max_auth_attempts = 5;
    let cfg = Arc::new(cfg);
    let slots = Arc::new(Semaphore::new(32));
    let mut tasks = HashMap::<u16, JoinHandle<()>>::new();
    loop {
        let ports = rows(&app.db.conn()?, "SELECT port FROM ports", [], |r| {
            r.get::<_, u16>(0)
        })?;
        tasks.retain(|p, h| {
            if !ports.contains(p) || h.is_finished() {
                h.abort();
                false
            } else {
                true
            }
        });
        for port in ports {
            if !(2210..=2219).contains(&port) || tasks.contains_key(&port) {
                continue;
            }
            let (app, cfg, slots) = (app.clone(), cfg.clone(), slots.clone());
            let Ok(sock) = TcpListener::bind(("0.0.0.0", port)).await else {
                eprintln!("port {port} unavailable");
                continue;
            };
            tasks.insert(
                port,
                tokio::spawn(async move {
                    while let Ok((stream, _)) = sock.accept().await {
                        let Ok(slot) = slots.clone().try_acquire_owned() else {
                            continue;
                        };
                        let cfg = cfg.clone();
                        let front = Front {
                            app: app.clone(),
                            port,
                            access: None,
                            up: None,
                            activity: None,
                            watch: None,
                        };
                        tokio::spawn(async move {
                            let _slot = slot;
                            if let Ok(Ok(session)) = timeout(
                                Duration::from_secs(20),
                                server::run_stream(cfg, stream, front),
                            )
                            .await
                                && let Err(e) = session.await
                            {
                                eprintln!("SSH session ended: {e}")
                            }
                        });
                    }
                }),
            );
        }
        sleep(Duration::from_secs(2)).await;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migrate_and_revoke_device_even_if_another_grant_exists() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = Db::init(tmp.path().into())?;
        db.conn()?.execute_batch(
            "INSERT INTO accounts VALUES('a','team','','',0);
          INSERT INTO ports VALUES(2210,'a','node','developer','test');
          INSERT INTO users VALUES('a','node','alice',2001,2001,1);
          INSERT INTO instances VALUES('a','node',1,'ready',0,'');
          INSERT INTO public_keys VALUES('a','node','alice','device','fp','device1');
          DROP TABLE bindings; PRAGMA user_version=3;",
        )?;
        db.issue("one", "team", "node", "alice", "read,ssh", 600)?;
        let db = Db::init(tmp.path().into())?;
        assert!(access(&db, 2210, "alice", "fp").is_ok());
        db.issue("two", "team", "node", "alice", "read,ssh", 600)?;
        db.revoke("one")?;
        assert!(access(&db, 2210, "alice", "fp").is_err());
        Ok(())
    }
}
