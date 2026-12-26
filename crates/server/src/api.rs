use crate::*;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use std::sync::LazyLock;
use tokio::sync::Semaphore;
use tokio::time::timeout;
static SLOTS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(32));
fn err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error":msg}))).into_response()
}
async fn serve(State(app): State<App>, req: Request) -> Response {
    let Ok(_slot) = SLOTS.try_acquire() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "busy");
    };
    let h = req.headers();
    if h.contains_key("origin")
        || req.uri().query().is_some()
        || h.get_all("authorization").iter().count() != 1
    {
        return err(StatusCode::UNAUTHORIZED, "API Key required");
    }
    let key = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or_default();
    let Ok(policy) = app.db.grant(&hash(key.as_bytes())) else {
        return err(StatusCode::UNAUTHORIZED, "invalid or expired API Key");
    };
    let path = req.uri().path().to_owned();
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    let get = req.method() == Method::GET;
    let (name, id, action) = match parts.as_slice() {
        ["v1", "accounts"] if get => ("", "", "accounts"),
        ["v1", "accounts", name, "instances"] => (*name, "", if get { "list" } else { "create" }),
        ["v1", "accounts", name, "instances", id] if get => (*name, *id, "show"),
        ["v1", "accounts", name, "instances", id, action] if !get => (*name, *id, *action),
        _ => return err(StatusCode::NOT_FOUND, "unknown route"),
    };
    if !get && req.method() != Method::POST {
        return err(StatusCode::METHOD_NOT_ALLOWED, "POST required");
    }
    if action != "accounts"
        && (name.is_empty()
            || name.contains('%')
            || !matches!(action, "list" | "create") && !ident(id))
    {
        return err(StatusCode::BAD_REQUEST, "invalid target");
    }
    let Ok(raw) = axum::body::to_bytes(req.into_body(), 1100000).await else {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "request too large");
    };
    let b = if raw.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&raw) {
            Ok(v) if v.is_object() => v,
            _ => return err(StatusCode::BAD_REQUEST, "JSON object required"),
        }
    };
    match timeout(
        Duration::from_secs(100),
        app.request(&policy, name, id, action, b),
    )
    .await
    {
        Ok(Ok(v)) => ([("cache-control", "no-store")], Json(v)).into_response(),
        Ok(Err(e)) => {
            let msg = e.to_string();
            let code = match msg.as_str() {
                "forbidden" => StatusCode::FORBIDDEN,
                "unknown instance" | "unknown account" | "unknown job" => StatusCode::NOT_FOUND,
                _ => StatusCode::CONFLICT,
            };
            err(
                code,
                if msg.contains("https://") || msg.contains("wss://") {
                    "upstream connection failed"
                } else {
                    &msg
                },
            )
        }
        Err(_) => err(
            StatusCode::GATEWAY_TIMEOUT,
            "timeout; recheck state before retry",
        ),
    }
}
pub async fn run(app: App) -> Result<()> {
    let l = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(l, Router::new().fallback(serve).with_state(app)).await?;
    Ok(())
}
impl App {
    pub fn report_users(&self, t: &Target, p: &Policy) -> Result<Value> {
        let c = self.db.conn()?;
        let mut result = vec![];
        for u in users(&c, t)? {
            if p.user(&u.name) {
                let n:i64=c.query_row("SELECT count(*) FROM public_keys WHERE account=? AND instance=? AND username=?",params![t.account,t.id,u.name],|r|r.get(0))?;
                let mut v = json!(u);
                v["key_count"] = json!(n);
                result.push(v)
            }
        }
        let state=c.query_row("SELECT state,revision,checked,detail FROM instances WHERE account=? AND instance=?",params![t.account,t.id],|r|Ok(json!({"state":r.get::<_,String>(0)?,"revision":r.get::<_,i64>(1)?,"checked":r.get::<_,i64>(2)?,"detail":r.get::<_,String>(3)?}))).optional()?.unwrap_or(json!({"state":"empty"}));
        Ok(json!({"users":result,"sync":state}))
    }
    fn summary(&self, p: &Policy, t: &Target, v: &Value) -> Result<Value> {
        let us = self.db.allowed(t, p)?;
        let port = if !us.is_empty() {
            self.db.port(t)?
        } else {
            None
        };
        Ok(
            json!({"id":t.id,"name":text(&v["name"]),"status":status(v),"users":us,"ssh_port":port,"desc":text(&v["desc"]),"cards":cards(v)}),
        )
    }
    pub async fn request(
        &self,
        p: &Policy,
        login_name: &str,
        id: &str,
        action: &str,
        b: Value,
    ) -> Result<Value> {
        if action == "accounts" {
            let accounts = rows(
                &self.db.conn()?,
                "SELECT id,login FROM accounts ORDER BY login",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )?
            .into_iter()
            .filter(|(id, _)| p.account(id))
            .map(|(_, name)| name)
            .collect::<Vec<_>>();
            return Ok(
                json!({"accounts":accounts,"scopes":p.scopes,"users":p.users,"instances":p.ids}),
            );
        }
        let scope = match action {
            "show" | "list" | "spec" => "read",
            "ssh-keys" => "ssh",
            "start" | "stop" | "create" | "delete" | "exec" | "users" | "jobs" => action,
            _ => bail!("unknown operation"),
        };
        let a = self
            .db
            .resolve(login_name)
            .map_err(|_| anyhow!("unknown account"))?;
        ensure!(p.account(&a), "unknown account");
        ensure!(p.scope(scope), "forbidden");
        let t = Target::new(&a, id);
        if !id.is_empty() {
            ensure!(p.target(&t), "unknown instance")
        }
        let who = text(&b["user"]);
        let op = text(&b["action"]);
        if action == "jobs" && !matches!(op.as_str(), "submit" | "rerun") {
            if matches!(
                op.as_str(),
                "sync" | "put" | "get" | "missing" | "env-create" | "env-list" | "env-remove"
            ) {
                return staging::request(&self.db, p, &t, &b, &op);
            }
            return scheduler::reports(&self.db, p, &t, &op, b["id"].as_i64().unwrap_or(0));
        }
        let cl = self.cloud(&a)?;
        let all = cl.list().await?;
        if action == "list" {
            let mut results = vec![];
            for item in all {
                let x = Target::new(&a, &text(&item["id"]));
                if p.target(&x) {
                    results.push(self.summary(p, &x, &item)?)
                }
            }
            return Ok(Value::Array(results));
        }
        if action == "create" {
            ensure!(p.ids.is_empty() && id.is_empty(), "forbidden");
            audit(&self.db.conn()?, &p.name, action, &t, "", "requested")?;
            return cl.create(&all, &b["stage"], b["apply"] == true).await;
        }
        let v = all
            .iter()
            .find(|v| text(&v["id"]) == id)
            .context("unknown instance")?;
        if !p.digest.is_empty() {
            let current = self.db.grant(&p.digest)?;
            ensure!(current.target(&t) && current.scope(scope), "forbidden")
        }
        match action {
            "show" => self.summary(p, &t, v),
            "spec" => Ok(spec(v, &text(&b["name"]))),
            "delete" => {
                let _hold = self.hold(&t)?;
                ensure!(!scheduler::blocked(&self.db, &t)?, "queued jobs exist");
                audit(&self.db.conn()?, &p.name, action, &t, "", "requested")?;
                cl.delete(&all, v, p, &text(&b["confirm"])).await
            }
            "start" | "stop" => {
                let _hold = self.hold(&t)?;
                ensure!(!scheduler::blocked(&self.db, &t)?, "scheduler busy");
                let state = status(v);
                let goal = if action == "start" {
                    "RUNNING"
                } else {
                    "STOPPED"
                };
                if state != goal {
                    ensure!(
                        matches!(
                            (action, state),
                            ("start", "STOPPED") | ("stop", "RUNNING" | "EXCEPTION")
                        ),
                        "instance not ready for this action"
                    );
                    audit(&self.db.conn()?, &p.name, action, &t, "", "requested")?;
                    cl.power(id, action).await?;
                    self.db.conn()?.execute(
                        "UPDATE instances SET state='pending' WHERE account=? AND instance=?",
                        params![a, id],
                    )?;
                }
                // An explicit start claims an idle managed node for manual use.
                if action == "start" {
                    self.db.write(|c| scheduler::close_bill(c, &t))?
                }
                Ok(json!({"id":id,"requested":goal,"status":state}))
            }
            "users" => {
                ensure!(p.scope("read"), "forbidden");
                if op == "list" {
                    return self.report_users(&t, p);
                }
                if op == "sync" {
                    ensure!(p.users.iter().any(|u| u == "*"), "forbidden")
                } else {
                    ensure!(p.user(&who) && who != manager(v), "forbidden");
                    self.db.change_user(&t, &p.name, &op, &who)?;
                }
                if status(v) == "RUNNING" {
                    let _guard = self
                        .enter(&t)
                        .context("desired state saved; sync pending while instance busy")?;
                    self.ready(&t, v)
                        .await
                        .context("desired state saved; sync failed (see user list)")?;
                }
                self.report_users(&t, p)
            }
            "ssh-keys" => {
                ensure!(
                    p.scope("read") && p.user(&who) && (op == "list" || p.scope("ssh-keys")),
                    "forbidden"
                );
                self.db.registration(
                    &t,
                    p,
                    &who,
                    &op,
                    &text(&b["label"]),
                    (&text(&b["public_key"]), &text(&b["grant"])),
                )
            }
            "exec" => {
                let _activity = self.enter(&t)?;
                ensure!(p.user(&who), "forbidden");
                let user = self
                    .db
                    .users(&t)?
                    .into_iter()
                    .find(|u| u.name == who && u.enabled)
                    .context("disabled user")?;
                let args: Vec<String> = serde_json::from_value(b["argv"].clone())?;
                ensure!(
                    !args.is_empty() && argv(&args).len() <= 65536,
                    "invalid command"
                );
                let up = self.ready(&t, v).await?;
                if !p.digest.is_empty() {
                    let current = self.db.grant(&p.digest)?;
                    ensure!(
                        current.target(&t) && current.user(&who) && current.scope("exec"),
                        "forbidden"
                    )
                }
                ensure!(self.db.users(&t)?.contains(&user), "disabled user");
                audit(&self.db.conn()?, &p.name, action, &t, &who, "authorized")?;
                Ok(up
                    .run(&up.command(&user, "exec", &argv(&args))?, &[])
                    .await?
                    .as_json())
            }
            "jobs" if op == "rerun" => {
                staging::rerun(&self.db, p, &t, b["id"].as_i64().unwrap_or_default(), v)
            }
            "jobs" => scheduler::submit(&self.db, p, &t, v, &b),
            _ => bail!("invalid action"),
        }
    }
}
