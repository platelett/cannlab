use crate::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::OpenOptionsExt, path::PathBuf};

#[derive(Clone)]
pub struct Db(pub PathBuf);
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub account: String,
    pub id: String,
}
impl Target {
    pub fn new(a: &str, i: &str) -> Self {
        Self {
            account: a.into(),
            id: i.into(),
        }
    }
}
#[derive(Clone, Default)]
pub struct Policy {
    pub name: String,
    pub digest: String,
    pub accounts: Vec<String>,
    pub ids: Vec<String>,
    pub users: Vec<String>,
    pub scopes: Vec<String>,
}
impl Policy {
    pub fn scope(&self, v: &str) -> bool {
        self.scopes.iter().any(|s| s == v)
    }
    pub fn account(&self, a: &str) -> bool {
        self.accounts.iter().any(|v| v == a)
    }
    pub fn target(&self, t: &Target) -> bool {
        self.account(&t.account) && (self.ids.is_empty() || self.ids.contains(&t.id))
    }
    pub fn user(&self, n: &str) -> bool {
        login(n) && self.users.iter().any(|v| v == "*" || v == n)
    }
}
pub fn random() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS randomness");
    URL_SAFE_NO_PAD.encode(b)
}
pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn strings(s: &str) -> Vec<String> {
    s.split(',')
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect()
}
fn array(raw: String) -> Result<Vec<String>> {
    Ok(serde_json::from_str::<Option<Vec<String>>>(&raw)?.unwrap_or_default())
}
pub fn rows<T>(
    c: &Connection,
    sql: &str,
    p: impl rusqlite::Params,
    f: impl FnMut(&rusqlite::Row) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    Ok(c.prepare(sql)?
        .query_map(p, f)?
        .collect::<rusqlite::Result<_>>()?)
}
pub fn audit(
    c: &Connection,
    actor: &str,
    op: &str,
    t: &Target,
    user: &str,
    result: &str,
) -> Result<()> {
    c.execute(
        "INSERT INTO audit(at,actor,action,account,instance,username,result) VALUES(?,?,?,?,?,?,?)",
        params![now(), actor, op, t.account, t.id, user, result],
    )?;
    Ok(())
}
impl Db {
    pub fn init(dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        let db = Self(dir.join("gateway.db"));
        let _ = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&db.0)?;
        let c = db.conn()?;
        let ver: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(matches!(ver, 0 | 3 | 4 | 5), "unsupported database schema");
        if ver != 5 {
            let tx = c.unchecked_transaction()?;
            tx.execute_batch(include_str!("schema.sql"))?;
            if ver == 3 {
                // Never guess which of several API keys owns a legacy device.
                for (t, n, serial) in rows(
                    &tx,
                    "SELECT account,instance,username,serial FROM public_keys",
                    [],
                    |r| {
                        Ok((
                            Target {
                                account: r.get(0)?,
                                id: r.get(1)?,
                            },
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    },
                )? {
                    if let Ok(d) = db.ssh_owner(&tx, &t, &n, "", "") {
                        tx.execute("INSERT INTO bindings VALUES(?,?)", params![serial, d])?;
                    }
                }
            }
            tx.commit()?;
        }
        Ok(db)
    }
    pub fn conn(&self) -> Result<Connection> {
        let c = Connection::open(&self.0)?;
        c.busy_timeout(Duration::from_secs(5))?;
        c.execute_batch("PRAGMA secure_delete=ON;")?;
        Ok(c)
    }
    pub fn write<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut c = self.conn()?;
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let v = f(&tx)?;
        tx.commit()?;
        Ok(v)
    }
    pub fn token(&self, id: &str) -> Result<String> {
        let (saved, tmp): (String, String) =
            self.conn()?
                .query_row("SELECT token,temp FROM accounts WHERE id=?", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
        if !saved.is_empty() {
            return Ok(saved);
        }
        ensure!(
            tmp.starts_with(".login-") && !tmp.contains('/'),
            "login required"
        );
        fs::read_to_string(PathBuf::from("/home/lab").join(tmp)).context("login required")
    }
    pub fn resolve(&self, name: &str) -> Result<String> {
        self.conn()?.query_row("SELECT id FROM accounts WHERE (login=?1 AND ?1!='') OR (?1='' AND id=(SELECT active FROM settings WHERE id=1))",[name],|r|r.get(0)).context("账号不存在或尚未选择")
    }
    pub fn users(&self, t: &Target) -> Result<Vec<User>> {
        users(&self.conn()?, t)
    }
    pub fn grant(&self, digest: &str) -> Result<Policy> {
        let c = self.conn()?;
        let mut st = c.prepare(
            "SELECT name,accounts,instances,scopes,users FROM grants WHERE digest=? AND expires>?",
        )?;
        let mut result = st.query(params![digest, now()])?;
        let r = result.next()?.context("unauthorized")?;
        Ok(Policy {
            name: r.get(0)?,
            digest: digest.into(),
            accounts: array(r.get(1)?)?,
            ids: array(r.get(2)?)?,
            scopes: array(r.get(3)?)?,
            users: array(r.get(4)?)?,
        })
    }
    pub fn issue(
        &self,
        name: &str,
        logins: &str,
        instances: &str,
        us: &str,
        sc: &str,
        ttl: u64,
    ) -> Result<String> {
        let ids = strings(instances);
        let users = strings(us);
        let scopes = strings(sc);
        ensure!(
            ident(name) && (60..=365 * 86400).contains(&ttl) && !scopes.is_empty(),
            "invalid name/ttl/scopes"
        );
        let accounts = strings(logins)
            .iter()
            .map(|a| self.resolve(a))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            !accounts.is_empty()
                && (instances.is_empty()
                    || (!ids.is_empty()
                        && accounts.len() == 1
                        && !scopes.iter().any(|v| v == "create")))
                && ids.iter().all(|s| ident(s)),
            "invalid instance restriction"
        );
        ensure!(
            users.iter().all(|v| v == "*" || login(v)),
            "invalid Linux user"
        );
        for s in &scopes {
            match s.as_str() {
                "read" | "create" | "start" | "stop" | "delete" => (),
                "ssh" | "ssh-keys" | "users" | "exec" | "jobs" => {
                    ensure!(!users.is_empty(), "--users required")
                }
                _ => bail!("unknown permission"),
            }
        }
        let key = format!("cl_{}", random());
        self.write(|c| {
            c.execute(
                "INSERT INTO grants VALUES(?,?,?,?,?,?,?)",
                params![
                    name,
                    hash(key.as_bytes()),
                    now() + ttl as i64,
                    json!(accounts).to_string(),
                    json!(ids).to_string(),
                    json!(scopes).to_string(),
                    json!(users).to_string()
                ],
            )?;
            audit(c, "local", "key.create", &Target::new("", ""), name, "ok")
        })?;
        Ok(key)
    }
    pub fn revoke(&self, name: &str) -> Result<()> {
        self.write(|c| {
            ensure!(
                c.execute("DELETE FROM grants WHERE name=?", [name])? == 1,
                "unknown key"
            );
            audit(c, "local", "key.revoke", &Target::new("", ""), name, "ok")
        })
    }
    pub fn change_user(&self, t: &Target, actor: &str, op: &str, n: &str) -> Result<()> {
        ensure!(login(n), "reserved or invalid username");
        self.write(|c|{
 match op{
 "add"=>{let uid:u32=c.query_row("SELECT COALESCE(MAX(uid),2000)+1 FROM users WHERE account=? AND instance=?",params![t.account,t.id],|r|r.get(0))?;
 ensure!(uid<=2999,"UID range exhausted");c.execute("INSERT INTO users VALUES(?,?,?,?,?,1)",params![t.account,t.id,n,uid,uid]).context("username already reserved")?;}
 "enable"|"disable"|"remove"=>{
 ensure!(c.execute("UPDATE users SET enabled=? WHERE account=? AND instance=? AND name=?",params![op=="enable",t.account,t.id,n])?==1,"unknown user");
 if op!="enable"{c.execute("UPDATE jobs SET cancel=1 WHERE account=? AND instance=? AND username=? AND finished=0",params![t.account,t.id,n])?;}
 if op=="remove"{c.execute("DELETE FROM public_keys WHERE account=? AND instance=? AND username=?",params![t.account,t.id,n])?;}
 }
 _=>bail!("unknown user action")
 }
 c.execute("INSERT INTO instances VALUES(?,?,1,'pending',0,'') ON CONFLICT(account,instance) DO UPDATE SET revision=revision+1,state='pending',detail=''",params![t.account,t.id])?;
 audit(c,actor,&format!("user.{op}"),t,n,"desired")
 })
    }
    fn ssh_owner(
        &self,
        c: &Connection,
        t: &Target,
        n: &str,
        digest: &str,
        label: &str,
    ) -> Result<String> {
        let mut candidates = rows(
            c,
            "SELECT digest FROM grants WHERE expires>?1 AND (?2='' OR digest=?2) AND (?3='' OR name=?3)",
            params![now(), digest, label],
            |r| r.get::<_, String>(0),
        )?;
        candidates.retain(|d| {
            self.grant(d)
                .is_ok_and(|p| p.scope("ssh") && p.target(t) && p.user(n))
        });
        ensure!(
            candidates.len() == 1,
            "need exactly one matching SSH grant, specify its name locally"
        );
        Ok(candidates.remove(0))
    }
    pub fn registration(
        &self,
        t: &Target,
        actor: &Policy,
        n: &str,
        op: &str,
        label: &str,
        device: (&str, &str),
    ) -> Result<Value> {
        let (public, owner) = device;
        self.write(|c|{
 let enabled:bool=c.query_row("SELECT enabled FROM users WHERE account=? AND instance=? AND name=?",params![t.account,t.id,n],|r|r.get(0)).context("unknown user")?;
 match op{
 "add"=>{
 ensure!(enabled&&!label.is_empty()&&label.len()<=64&&label.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)),"invalid label or disabled user");
 ensure!(public.len()<16384&&public.trim().lines().count()==1,"expected one public key");
 let pk=russh::keys::PublicKey::from_openssh(public.trim()).context("invalid OpenSSH public key")?;
 let fp=pk.fingerprint(russh::keys::HashAlg::Sha256).to_string();
 let digest=self.ssh_owner(c,t,n,&actor.digest,owner)?;
 let old:Option<(String,String)>=c.query_row("SELECT fp,serial FROM public_keys WHERE account=? AND instance=? AND username=? AND label=?",params![t.account,t.id,n,label],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
 let serial=if let Some((old,serial))=old {
     ensure!(fp==old,"label exists");
     serial
 }else{
     let serial=random();
     c.execute("INSERT INTO public_keys VALUES(?,?,?,?,?,?)",params![t.account,t.id,n,label,fp,serial]).context("duplicate fingerprint")?;
     serial
 };
 c.execute("INSERT OR IGNORE INTO bindings VALUES(?,?)",params![serial,digest])?;
 let bound:String=c.query_row("SELECT digest FROM bindings WHERE serial=?",[serial],|r|r.get(0))?;
 ensure!(bound==digest,"key already bound, remove before reassignment");
 }
 "remove"=>{ensure!(c.execute("DELETE FROM public_keys WHERE account=? AND instance=? AND username=? AND (label=? OR fp=?)",params![t.account,t.id,n,label,label])?==1,"missing public key");}
 "list"=>(),_=>bail!("invalid key operation")
 }
 if op!="list"{audit(c,&actor.name,&format!("ssh-key.{op}"),t,n,"ok")?}
 Ok(json!(rows(c,"SELECT label,fp FROM public_keys WHERE account=? AND instance=? AND username=? ORDER BY label",params![t.account,t.id,n],|r|Ok(json!({"label":r.get::<_,String>(0)?,"fingerprint":r.get::<_,String>(1)?})))?))
 })
    }
    pub fn port(&self, t: &Target) -> Result<Option<u16>> {
        Ok(self
            .conn()?
            .query_row(
                "SELECT port FROM ports WHERE account=? AND instance=?",
                params![t.account, t.id],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub fn allowed(&self, t: &Target, p: &Policy) -> Result<Vec<String>> {
        if !p.scope("ssh") || !p.target(t) {
            return Ok(vec![]);
        }
        Ok(rows(&self.conn()?,"SELECT DISTINCT u.name FROM users u JOIN public_keys k ON u.account=k.account AND u.instance=k.instance AND u.name=k.username WHERE u.account=? AND u.instance=? AND u.enabled=1 AND (?3='' OR EXISTS(SELECT 1 FROM bindings b WHERE b.serial=k.serial AND b.digest=?3)) ORDER BY u.name",params![t.account,t.id,p.digest],|r|r.get::<_,String>(0))?.into_iter().filter(|n|p.user(n)).collect())
    }
}
pub fn users(c: &Connection, t: &Target) -> Result<Vec<User>> {
    rows(
        c,
        "SELECT name,uid,gid,enabled FROM users WHERE account=? AND instance=? ORDER BY uid",
        params![t.account, t.id],
        |r| {
            Ok(User {
                name: r.get(0)?,
                uid: r.get(1)?,
                gid: r.get(2)?,
                enabled: r.get(3)?,
            })
        },
    )
}
