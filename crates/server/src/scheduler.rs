//! Single controller per SQLite volume. Only a confirmed, scheduler-owned
//! boot can trigger an automatic shutdown. Never replay an uncertain dispatch.
use crate::*;
use link::Remote;
use rusqlite::Connection;
use std::collections::BTreeMap;
use tokio::time::{sleep, timeout};
pub fn blocked(db: &Db, t: &Target) -> Result<bool> {
    Ok(db.conn()?.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE account=?1 AND instance=?2 AND finished=0) OR EXISTS(SELECT 1 FROM power WHERE account=?1 AND instance=?2 AND phase='STOPPING')",params![t.account,t.id],|r|r.get(0))?)
}
pub struct Hold(App, Target);
impl Drop for Hold {
    fn drop(&mut self) {
        self.0.exclusive.lock().unwrap().remove(&self.1);
    }
}
impl App {
    pub fn hold(&self, t: &Target) -> Result<Hold> {
        let busy = self.busy.lock().unwrap();
        ensure!(
            !busy.contains_key(t) && self.exclusive.lock().unwrap().insert(t.clone()),
            "instance busy"
        );
        Ok(Hold(self.clone(), t.clone()))
    }
}
pub fn submit(db: &Db, p: &Policy, t: &Target, v: &Value, b: &Value) -> Result<Value> {
    let n = text(&b["user"]);
    let limit = b["limit"].as_u64().context("time required")?;
    let name = text(&b["name"]);
    ensure!(
        name.len() <= 120 && !name.chars().any(char::is_control),
        "invalid name"
    );
    let count = cards(v);
    ensure!(count >= 1, "only NPU instances may be scheduled");
    ensure!(p.target(t) && p.scope("jobs") && p.user(&n), "forbidden");
    db.write(|c|{
 let u=users(c,t)?.into_iter().find(|u|u.enabled&&u.name==n).context("unknown or disabled user")?;
 let task=Task{id:random(),user:u,limit,script:text(&b["script"])};task.validate()?;
 let backlog:i64=c.query_row("SELECT count(*) FROM jobs WHERE finished=0 AND account=? AND instance=?",params![t.account,t.id],|r|r.get(0))?;
 ensure!(backlog<128,"queue full");
 c.execute("INSERT INTO jobs(run_id,account,instance,username,actor,authority,name,script,limit_sec,state,queued,cards,changed) VALUES(?,?,?,?,?,?,?,?,?,'QUEUED',?,?,?)",params![task.id,t.account,t.id,n,p.name,p.digest,name,task.script,limit,now(),count,now()])?;
 let id=c.last_insert_rowid();audit(c,&p.name,"job.submit",t,&n,&id.to_string())?;Ok(json!({"id":id,"state":"QUEUED","limit":limit}))
 })
}
pub fn reports(db: &Db, p: &Policy, t: &Target, op: &str, id: i64) -> Result<Value> {
    ensure!(p.scope("jobs") && p.target(t), "forbidden");
    let c = db.conn()?;
    if matches!(op, "logs" | "cancel") {
        let (n, d): (String, String) = c
            .query_row(
                "SELECT username,authority FROM jobs WHERE account=? AND instance=? AND id=?",
                params![t.account, t.id, id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .context("unknown job")?;
        ensure!(
            p.user(&n) && (d == p.digest || p.scope("users")),
            "forbidden"
        );
        if op == "cancel" {
            return db.write(|tx|{
 let changed=tx.execute("UPDATE jobs SET cancel=1, state=CASE WHEN state='QUEUED' THEN 'CANCELLED' ELSE state END, finished=CASE WHEN state='QUEUED' THEN ? ELSE 0 END, script=CASE WHEN state='QUEUED' THEN '' ELSE script END WHERE id=? AND finished=0",params![now(),id])?;
 audit(tx,&p.name,"job.cancel",t,&n,&id.to_string())?;
 Ok(json!({"id":id,"requested":changed>0}))
 });
        }
        return Ok(c.query_row("SELECT state,log,code FROM jobs WHERE id=?",[id],|r|Ok(json!({"id":id,"state":r.get::<_,String>(0)?,"log":r.get::<_,String>(1)?,"code":r.get::<_,Option<i32>>(2)?})))?);
    }
    if op == "usage" {
        let mut totals = BTreeMap::<String, i64>::new();
        for (n, secs) in rows(
            &c,
            "SELECT username,SUM(MAX(0,(CASE WHEN finished=0 THEN ? ELSE finished END)-started)*cards) FROM jobs WHERE account=? AND instance=? AND started>0 GROUP BY username",
            params![now(), t.account, t.id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )? {
            if p.user(&n) {
                totals.insert(n, secs);
            }
        }
        let seconds: i64 = totals.values().sum();
        let managed:i64=c.query_row("SELECT COALESCE(SUM((finish-start)*cards),0) FROM bills WHERE account=? AND instance=?",params![t.account,t.id],|r|r.get(0))?;
        let ongoing: i64 = c
            .query_row(
                "SELECT (? - since)*cards FROM power WHERE account=? AND instance=?",
                params![now(), t.account, t.id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        return Ok(
            json!({"user_card_seconds":totals,"job_card_hours":seconds as f64/3600.0,"estimated_auto_power_card_hours":(managed+ongoing) as f64/3600.0,"meter":"estimate, not provider billing"}),
        );
    }
    ensure!(matches!(op, "queue" | "history"), "invalid operation");
    let mut items = rows(
        &c,
        "SELECT id,username,name,state,limit_sec,queued,started,finished,code,cancel,authority FROM jobs WHERE account=? AND instance=? AND (finished=0)=? ORDER BY id DESC",
        params![t.account, t.id, op == "queue"],
        |r| {
            Ok((
                r.get::<_, String>(10)?,
                json!({"id":r.get::<_,i64>(0)?,"user":r.get::<_,String>(1)?,"name":r.get::<_,String>(2)?,"state":r.get::<_,String>(3)?,"limit":r.get::<_,i64>(4)?,"queued":r.get::<_,i64>(5)?,"started":r.get::<_,i64>(6)?,"finished":r.get::<_,i64>(7)?,"code":r.get::<_,Option<i32>>(8)?,"cancel_requested":r.get::<_,bool>(9)?}),
            ))
        },
    )?;
    items.retain(|(d, v)| p.user(&text(&v["user"])) && (*d == p.digest || p.scope("users")));
    if op == "queue" {
        items.reverse()
    } else {
        items.truncate(200)
    }
    Ok(json!(items.into_iter().map(|(_, v)| v).collect::<Vec<_>>()))
}
struct Job {
    id: i64,
    run: String,
    user: String,
    digest: String,
    script: String,
    limit: i64,
    state: String,
    cancel: bool,
    changed: i64,
}
fn next(c: &Connection, t: &Target) -> Result<Option<Job>> {
    Ok(c.query_row("SELECT id,run_id,username,authority,script,limit_sec,state,cancel,changed FROM jobs WHERE account=? AND instance=? AND finished=0 ORDER BY (state='QUEUED'),id LIMIT 1",params![t.account,t.id],|r|Ok(Job{id:r.get(0)?,run:r.get(1)?,user:r.get(2)?,digest:r.get(3)?,script:r.get(4)?,limit:r.get(5)?,state:r.get(6)?,cancel:r.get(7)?,changed:r.get(8)?})).optional()?)
}
fn finish(db: &Db, t: &Target, j: &Job, state: &str) -> Result<()> {
    db.write(|c| {
        c.execute(
            "UPDATE jobs SET state=?,finished=?,script='' WHERE id=? AND finished=0",
            params![state, now(), j.id],
        )?;
        audit(c, "scheduler", state, t, &j.user, &j.id.to_string())
    })
}
fn phase(c: &Connection, t: &Target) -> Result<Option<(String, i64, i64)>> {
    Ok(c.query_row(
        "SELECT phase,since,idle FROM power WHERE account=? AND instance=?",
        params![t.account, t.id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()?)
}
pub fn close_bill(c: &Connection, t: &Target) -> Result<()> {
    c.execute("INSERT INTO bills SELECT account,instance,since,?,cards FROM power WHERE account=? AND instance=?",params![now(),t.account,t.id])?;
    c.execute(
        "DELETE FROM power WHERE account=? AND instance=?",
        params![t.account, t.id],
    )?;
    Ok(())
}
fn permitted(db: &Db, t: &Target, j: &Job) -> Result<User> {
    let p = db.grant(&j.digest)?;
    ensure!(
        !j.cancel && p.scope("jobs") && p.target(t) && p.user(&j.user),
        "cancelled or expired"
    );
    db.users(t)?
        .into_iter()
        .find(|u| u.name == j.user && u.enabled)
        .context("user disabled")
}
fn apply(db: &Db, t: &Target, j: &Job, r: Outcome) -> Result<()> {
    ensure!(
        matches!(
            r.state.as_str(),
            "STARTING" | "RUNNING" | "SUCCEEDED" | "FAILED" | "CANCELLED" | "TIMEOUT"
        ),
        "unknown result"
    );
    let terminal = r.finished > 0;
    let state = if r.state == "STARTING" {
        "DISPATCHING"
    } else {
        &r.state
    };
    db.write(|c|{
 c.execute("UPDATE jobs SET state=?,started=?,finished=?,code=?,log=?,script='',changed=CASE WHEN state!=? THEN ? ELSE changed END WHERE id=? AND finished=0",params![state,r.started,r.finished,r.code,r.log,state,now(),j.id])?;
 if terminal{audit(c,"scheduler",state,t,&j.user,&j.id.to_string())?}
 Ok(())})
}

async fn advance(app: &App, t: &Target, v: &Value, remote: &mut Option<Remote>) -> Result<()> {
    let db = &app.db;
    let power = phase(&db.conn()?, t)?;
    let job = next(&db.conn()?, t)?;
    let state = status(v);
    if state != "RUNNING" {
        *remote = None
    }
    if let Some(ref j) = job {
        if j.state == "QUEUED" && permitted(db, t, j).is_err() {
            return finish(db, t, j, "CANCELLED");
        }
        if j.state != "QUEUED" && state == "STOPPED" {
            return finish(db, t, j, "LOST");
        }
    }
    if let Some((ph, since, idle)) = power.as_ref() {
        if state == "STOPPED" && (*ph != "STARTING" || now() - since > 600) {
            db.write(|c| close_bill(c, t))?;
            if ph == "STARTING"
                && let Some(j) = job
            {
                finish(db, t, &j, "BOOT_FAILED")?
            }
            return Ok(());
        }
        if ph == "STOPPING" {
            if state == "RUNNING" && now() - idle > 120 {
                app.cloud(&t.account)?.power(&t.id, "stop").await?;
                db.conn()?.execute(
                    "UPDATE power SET idle=? WHERE account=? AND instance=?",
                    params![now(), t.account, t.id],
                )?;
            }
            return Ok(());
        }
        if state == "RUNNING" && ph == "STARTING" {
            db.conn()?.execute(
                "UPDATE power SET phase='ON' WHERE account=? AND instance=?",
                params![t.account, t.id],
            )?;
        }
    }
    let Some(j) = job else {
        *remote = None;
        if let Some((_, _, idle)) = power
            && state == "RUNNING"
        {
            if idle == 0 {
                db.conn()?.execute(
                    "UPDATE power SET idle=? WHERE account=? AND instance=?",
                    params![now(), t.account, t.id],
                )?;
            } else if now() - idle >= app.idle {
                let stop = db.write(|c| {
                    if next(c, t)?.is_some() {
                        return Ok(false);
                    }
                    c.execute(
                        "UPDATE power SET phase='STOPPING',idle=? WHERE account=? AND instance=?",
                        params![now(), t.account, t.id],
                    )?;
                    audit(c, "scheduler", "power.stop", t, "", "requested")?;
                    Ok(true)
                })?;
                if stop {
                    app.cloud(&t.account)?.power(&t.id, "stop").await?;
                }
            }
        }
        return Ok(());
    };
    if power.is_some() {
        db.conn()?.execute(
            "UPDATE power SET idle=0 WHERE account=? AND instance=?",
            params![t.account, t.id],
        )?;
    }
    if state == "STOPPED" && power.is_none() {
        let p = db.grant(&j.digest)?;
        if !p.scope("start") || !p.scope("stop") {
            return finish(db, t, &j, "NO_POWER_PERMISSION");
        }
        let start=db.write(|c|{
 let changed=c.execute("INSERT OR IGNORE INTO power(account,instance,phase,since,cards) SELECT account,instance,'STARTING',?,cards FROM jobs WHERE id=? AND state='QUEUED' AND cancel=0",params![now(),j.id])?;
 if changed==1{audit(c,"scheduler","power.start",t,&j.user,"requested")?}Ok(changed==1)
 })?;
        if start && app.cloud(&t.account)?.power(&t.id, "start").await.is_err() {
            // A rejected or ambiguous start must never confer power-off ownership.
            db.write(|c| {
                c.execute(
                    "DELETE FROM power WHERE account=? AND instance=?",
                    params![t.account, t.id],
                )?;
                Ok(())
            })?;
            finish(db, t, &j, "START_UNCONFIRMED")?
        }
        return Ok(());
    }
    if matches!(state, "EXCEPTION" | "FAILED") {
        return finish(db, t, &j, "BOOT_FAILED");
    }
    if state != "RUNNING" {
        return Ok(());
    }
    if j.state != "QUEUED" && now() - j.changed > j.limit + 180 {
        return finish(db, t, &j, "LOST");
    }
    if remote.is_none() {
        match app.ready(t, v).await {
            Ok(up) => *remote = Some(up),
            Err(e) => {
                if j.state == "QUEUED" {
                    let n: i64 = db.conn()?.query_row(
                        "UPDATE jobs SET attempts=attempts+1 WHERE id=? RETURNING attempts",
                        [j.id],
                        |r| r.get(0),
                    )?;
                    if n >= 3 {
                        finish(db, t, &j, "INIT_FAILED")?
                    }
                }
                return Err(e);
            }
        }
    }
    let up = remote.as_ref().context("worker unavailable")?;
    let (op, body) = if j.state == "QUEUED" {
        let u = permitted(db, t, &j)?;
        let payload = serde_json::to_vec(&Task {
            id: j.run.clone(),
            user: u,
            script: j.script.clone(),
            limit: j.limit as u64,
        })?;
        let n=db.conn()?.execute("UPDATE jobs SET state='DISPATCHING',changed=? WHERE id=? AND state='QUEUED' AND cancel=0",params![now(),j.id])?;
        if n != 1 {
            return Ok(());
        }
        ("start", payload)
    } else if permitted(db, t, &j).is_err() {
        ("cancel", vec![])
    } else {
        ("status", vec![])
    };
    let result = timeout(Duration::from_secs(20), up.job(&j.run, op, &body)).await;
    match result {
        Ok(Ok(r)) => apply(db, t, &j, r),
        _ => {
            *remote = None;
            db.conn()?.execute(
                "UPDATE jobs SET state='UNKNOWN' WHERE id=? AND finished=0",
                [j.id],
            )?;
            bail!("runner state uncertain; will query without replay")
        }
    }
}
async fn worker(app: App, t: Target) {
    let mut remote = None;
    loop {
        if !blocked(&app.db, &t).unwrap_or(true)
            && app
                .db
                .conn()
                .and_then(|c| phase(&c, &t))
                .is_ok_and(|p| p.is_none())
        {
            return;
        }
        if let Ok(_hold) = app.hold(&t) {
            let cycle = async {
                let rows = app.cloud(&t.account)?.list().await?;
                let v = rows
                    .iter()
                    .find(|v| text(&v["id"]) == t.id)
                    .context("instance missing")?;
                advance(&app, &t, v, &mut remote).await
            };
            if let Err(e) = cycle.await {
                eprintln!("scheduler {}: {e}", t.id)
            }
        }
        sleep(Duration::from_secs(4)).await;
    }
}
pub async fn run(app: App) -> Result<()> {
    let mut tasks = HashMap::<Target, tokio::task::JoinHandle<()>>::new();
    let mut seen = HashMap::new();
    let mut last = 0;
    loop {
        tasks.retain(|_, h| !h.is_finished());
        let pending = rows(
            &app.db.conn()?,
            "SELECT account,instance FROM power UNION SELECT account,instance FROM jobs WHERE finished=0",
            [],
            |r| {
                Ok(Target {
                    account: r.get(0)?,
                    id: r.get(1)?,
                })
            },
        )?;
        for t in pending {
            tasks
                .entry(t.clone())
                .or_insert_with(|| tokio::spawn(worker(app.clone(), t)));
        }
        if now() - last >= 45 {
            last = now();
            let targets = rows(
                &app.db.conn()?,
                "SELECT account,instance,state,checked FROM instances",
                [],
                |r| {
                    Ok((
                        Target {
                            account: r.get(0)?,
                            id: r.get(1)?,
                        },
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )?;
            for (t, prev, checked) in targets {
                if tasks.contains_key(&t) {
                    continue;
                }
                let a = app.clone();
                let initial = seen.insert(t.clone(), true).is_none();
                tokio::spawn(async move {
                    let result:Result<()>=async{
 let all=a.cloud(&t.account)?.list().await?;
 if let Some(v)=all.iter().find(|v|text(&v["id"])==t.id){
 if status(v)=="RUNNING"{
 if initial||prev!="ready"||now()-checked>600{let _activity=a.enter(&t)?;a.ready(&t,v).await?;}
 }else{a.db.conn()?.execute("UPDATE instances SET state='pending' WHERE account=? AND instance=?",params![t.account,t.id])?;}
 }
 Ok(())}.await;
                    if let Err(e) = result {
                        eprintln!("user sync skipped: {e}")
                    }
                });
            }
        }
        sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        _tmp: tempfile::TempDir,
        app: App,
        p: Policy,
        t: Target,
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let tmp = tempfile::tempdir()?;
            let db = Db::init(tmp.path().into())?;
            db.conn()?
                .execute("INSERT INTO accounts VALUES('account','team','','',0)", [])?;
            let t = Target::new("account", "node");
            db.change_user(&t, "test", "add", "alice")?;
            let key = db.issue("one", "team", "node", "alice", "read,jobs", 600)?;
            let p = db.grant(&hash(key.as_bytes()))?;
            Ok(Self {
                _tmp: tmp,
                app: App::new(db),
                p,
                t,
            })
        }
        fn enqueue(&self) -> Result<i64> {
            let b = json!({"name":"training","limit":10,"script":"true","user":"alice"});
            Ok(
                submit(&self.app.db, &self.p, &self.t, &json!({"desc":"2*NPU"}), &b)?["id"]
                    .as_i64()
                    .unwrap(),
            )
        }
    }
    #[test]
    fn fifo_permissions_and_accounting() -> Result<()> {
        let f = Fixture::new()?;
        let db = &f.app.db;
        let a = f.enqueue()?;
        let b = f.enqueue()?;
        let j = next(&db.conn()?, &f.t)?.unwrap();
        assert_eq!(a, j.id);
        let other = Policy {
            digest: "different".into(),
            ..f.p.clone()
        };
        assert!(reports(db, &other, &f.t, "cancel", a).is_err());
        assert!(reports(db, &other, &f.t, "logs", a).is_err());
        assert!(reports(db, &f.p, &Target::new("account", "different"), "history", 0).is_err());
        assert!(f.app.enter(&f.t).is_err());
        apply(
            db,
            &f.t,
            &j,
            Outcome {
                state: "SUCCEEDED".into(),
                started: 100,
                finished: 109,
                code: Some(0),
                log: "done".into(),
            },
        )?;
        assert_eq!(next(&db.conn()?, &f.t)?.unwrap().id, b);
        assert_eq!(
            reports(db, &f.p, &f.t, "usage", 0)?["user_card_seconds"]["alice"],
            18
        );
        reports(db, &f.p, &f.t, "cancel", b)?;
        assert!(!blocked(db, &f.t)?);
        assert_eq!(
            reports(db, &f.p, &f.t, "history", 0)?[0]["state"],
            "CANCELLED"
        );
        Ok(())
    }
    #[tokio::test]
    async fn stopped_without_power_scope_and_revocation() -> Result<()> {
        let f = Fixture::new()?;
        for expected in ["NO_POWER_PERMISSION", "CANCELLED"] {
            let id = f.enqueue()?;
            if expected == "CANCELLED" {
                f.app.db.revoke("one")?;
            }
            advance(&f.app, &f.t, &json!({"status":4}), &mut None).await?;
            let state: String =
                f.app
                    .db
                    .conn()?
                    .query_row("SELECT state FROM jobs WHERE id=?", [id], |r| r.get(0))?;
            assert_eq!(state, expected);
        }
        assert!(phase(&f.app.db.conn()?, &f.t)?.is_none());
        Ok(())
    }
    #[tokio::test]
    async fn manual_power_and_idle_sessions() -> Result<()> {
        let f = Fixture::new()?;
        let c = f.app.db.conn()?;
        advance(&f.app, &f.t, &json!({"status":2}), &mut None).await?;
        assert!(phase(&c, &f.t)?.is_none());
        c.execute(
            "INSERT INTO power VALUES('account','node','ON',?,?,2)",
            params![now() - 100, now() - 99],
        )?;
        let activity = f.app.enter(&f.t)?;
        assert!(f.app.hold(&f.t).is_err());
        drop(activity);
        assert_eq!(phase(&c, &f.t)?.unwrap().2, 0);
        advance(&f.app, &f.t, &json!({"status":4}), &mut None).await?;
        assert!(phase(&c, &f.t)?.is_none());
        assert!(
            reports(&f.app.db, &f.p, &f.t, "usage", 0)?["estimated_auto_power_card_hours"]
                .as_f64()
                .unwrap()
                >= 200.0 / 3600.0
        );
        Ok(())
    }
}
