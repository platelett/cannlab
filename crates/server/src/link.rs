use crate::*;
use russh::{
    ChannelMsg, client,
    keys::{self, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use std::fs;
use tokio::time::timeout;

pub struct Peer(String);
pub struct Remote {
    pub ssh: client::Handle<Peer>,
    pub runner: String,
}
static TRUST: Mutex<()> = Mutex::new(());
impl client::Handler for Peer {
    type Error = anyhow::Error;
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool> {
        let _guard = TRUST.lock().unwrap();
        let filename = env::var("CANNLAB_TRUST").unwrap_or_else(|_| "/trust/known_hosts".into());
        let pk = key.public_key();
        let known = keys::known_hosts::known_host_keys_path(&self.0, 22, &filename)?;
        if known.is_empty() {
            keys::known_hosts::learn_known_hosts_path(&self.0, 22, &pk, &filename)?;
            return Ok(true);
        }
        Ok(known.iter().any(|(_, k)| k.key_data() == pk.key_data()))
    }
}
pub struct Output {
    pub code: u32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}
impl Output {
    pub fn checked(self) -> Result<Vec<u8>> {
        ensure!(
            self.code == 0,
            "remote operation failed (exit {})",
            self.code
        );
        Ok(self.stdout)
    }
    pub fn as_json(&self) -> Value {
        json!({"exit":self.code,"stdout":String::from_utf8_lossy(&self.stdout),"stderr":String::from_utf8_lossy(&self.stderr),"truncated":self.truncated})
    }
}
impl Remote {
    pub async fn dial(cl: &Cloud, v: &Value) -> Result<Self> {
        let id = text(&v["id"]);
        let user = manager(v);
        ensure!(
            status(v) == "RUNNING" && ident(&user) && user != "root",
            "instance not ready"
        );
        let key = cl.identity(&id).await?;
        let socket = cl.tunnel(&id).await?;
        let mut cfg = client::Config::default();
        cfg.keepalive_interval = Some(Duration::from_secs(20));
        cfg.keepalive_max = 3;
        cfg.preferred.key = std::borrow::Cow::Owned(vec![keys::Algorithm::Ed25519]);
        let mut ssh = client::connect_stream(Arc::new(cfg), socket, Peer(format!("cannlab-{id}")))
            .await
            .context("SSH handshake failed; verify instance host key")?;
        let alg = ssh.best_supported_rsa_hash().await?.flatten();
        let result = ssh
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), alg))
            .await?;
        ensure!(result.success(), "SSH rejected by instance");
        Ok(Self {
            ssh,
            runner: String::new(),
        })
    }
    pub async fn run(&self, cmd: &str, data: &[u8]) -> Result<Output> {
        let mut ch = self.ssh.channel_open_session().await?;
        ch.exec(true, cmd).await?;
        if !data.is_empty() {
            ch.data(data).await?
        }
        ch.eof().await?;
        let mut out = Output {
            code: 255,
            stdout: vec![],
            stderr: vec![],
            truncated: false,
        };
        while let Some(msg) = ch.wait().await {
            let (b, d) = match msg {
                ChannelMsg::Data { data } => (&mut out.stdout, data),
                ChannelMsg::ExtendedData { data, .. } => (&mut out.stderr, data),
                ChannelMsg::ExitStatus { exit_status } => {
                    out.code = exit_status;
                    continue;
                }
                ChannelMsg::Close => break,
                _ => continue,
            };
            let n = (2 * 1024 * 1024 - b.len()).min(d.len());
            b.extend(&d[..n]);
            out.truncated |= n != d.len();
        }
        Ok(out)
    }
    pub async fn setup(&mut self, people: &[User]) -> Result<()> {
        let arch = String::from_utf8(self.run("uname -m", &[]).await?.checked()?)?;
        let suffix = match arch.trim() {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            _ => bail!("unsupported worker architecture"),
        };
        let path =
            PathBuf::from(env::var("CANNLAB_RUNNERS").unwrap_or_else(|_| "/opt/runners".into()))
                .join(suffix);
        let bin = fs::read(path).context("worker binary unavailable")?;
        let digest = hash(&bin);
        let runner = format!("/run/cannlab-v4/runner-{digest}");
        let check = format!(
            "test -x {runner} && test \"$(sha256sum {runner} | cut -d ' ' -f1)\" = {digest}"
        );
        if self
            .run(&format!("sudo -n /bin/sh -c {}", quote(&check)), &[])
            .await?
            .code
            != 0
        {
            // Neither arbitrary user arguments nor user-controlled paths enter this installer.
            let install = format!(
                "set -eu; umask 077; install -d -m 700 -o root -g root /run/cannlab-v4; tmp=$(mktemp /run/cannlab-v4/.new.XXXXXXXX); trap 'rm -f \"$tmp\"' EXIT; cat > \"$tmp\"; test \"$(sha256sum \"$tmp\" | cut -d ' ' -f1)\" = {digest}; chmod 700 \"$tmp\"; mv -f \"$tmp\" {runner}"
            );
            self.run(&format!("sudo -n /bin/sh -c {}", quote(&install)), &bin)
                .await?
                .checked()
                .context("runner installation failed")?;
        }
        self.runner = format!("sudo -n -- {runner}");
        let res = self
            .run(
                &format!("{} sync", self.runner),
                &serde_json::to_vec(people)?,
            )
            .await?;
        if res.code != 0 {
            let err = String::from_utf8_lossy(&res.stderr);
            for s in [
                "UID/GID collision",
                "unmanaged user",
                "unsafe home",
                "NPU permissions denied",
                "unexpected groups",
                "group collision",
            ] {
                if err.contains(s) {
                    bail!("{s}")
                }
            }
            bail!("account sync failed; check sudo and instance tools")
        }
        ensure!(res.stdout == b"ready\n", "runner did not confirm");
        Ok(())
    }
    pub fn command(&self, user: &User, action: &str, arg: &str) -> Result<String> {
        user.validate()?;
        ensure!(
            user.enabled
                && !self.runner.is_empty()
                && matches!(action, "exec" | "shell" | "sftp" | "attach")
                && !arg.contains('\0'),
            "invalid session"
        );
        Ok(format!(
            "{} {} {} {} {}",
            self.runner,
            action,
            user.name,
            user.uid,
            quote(arg)
        ))
    }
    pub async fn job(&self, id: &str, op: &str, body: &[u8]) -> Result<Outcome> {
        ensure!(
            ident(id) && matches!(op, "start" | "cancel" | "status" | "reserve"),
            "bad job request"
        );
        let r = self
            .run(&format!("{} {op} {id}", self.runner), body)
            .await?
            .checked()?;
        Ok(serde_json::from_slice(&r)?)
    }
}
impl App {
    pub async fn ready(&self, t: &Target, v: &Value) -> Result<Remote> {
        ensure!(
            text(&v["id"]) == t.id && status(v) == "RUNNING",
            "not running"
        );
        let (rev, people) = self.db.write(|c| {
            let rev: i64 = c
                .query_row(
                    "SELECT revision FROM instances WHERE account=? AND instance=?",
                    params![t.account, t.id],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(0);
            Ok((rev, users(c, t)?))
        })?;
        ensure!(
            !people.is_empty() && people.iter().all(|u| u.name != manager(v)),
            "no managed users or reserved identity"
        );
        let result = timeout(Duration::from_secs(60), async {
            let mut up = Remote::dial(&self.cloud(&t.account)?, v).await?;
            up.setup(&people).await?;
            Ok::<_, anyhow::Error>(up)
        })
        .await
        .unwrap_or_else(|_| Err(anyhow!("initialization timed out")));
        self.db.write(|c|{
 let state=if result.is_ok(){"ready"}else{"failed"};
 let detail=result.as_ref().err().map(|e|e.to_string()).unwrap_or_default();
 ensure!(c.execute("UPDATE instances SET state=?,checked=?,detail=? WHERE account=? AND instance=? AND revision=?",params![state,now(),detail,t.account,t.id,rev])?==1,"users changed during sync");
 audit(c,"system","sync",t,"",state)
 })?;
        result
    }
}
