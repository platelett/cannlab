use crate::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, Method, Url};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};

const PREFIX: &str = "https://dev.gitcode.com/api/v1/proxy";
const API: &str = "/DevContainerService/open-api-inner/v1/devenv";
#[derive(Clone)]
pub struct Cloud {
    http: Client,
    token: String,
}
pub fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}
pub fn status(v: &Value) -> &'static str {
    match v["status"].as_i64().unwrap_or(-99) {
        -1 => "FAILED",
        0 => "PENDING",
        1 => "CREATING",
        2 => "RUNNING",
        3 => "BOOTING",
        4 => "STOPPED",
        5 => "STOPPING",
        6 => "DELETING",
        7 => "ARCHIVING",
        8 => "RESTARTING",
        9 => "EXCEPTION",
        _ => "UNKNOWN",
    }
}
pub fn body(v: &Value) -> Value {
    if let Some(s) = v["content"].as_str() {
        serde_json::from_str(s).unwrap_or_default()
    } else {
        v["content"].clone()
    }
}
pub fn manager(v: &Value) -> String {
    let mut name = text(&v["username"]);
    if name.is_empty() {
        name = text(&body(v)["username"])
    }
    name
}
pub fn cards(v: &Value) -> i64 {
    let d = text(&v["desc"]).to_ascii_uppercase();
    if let Some((n, _)) = d.split_once("*NPU") {
        return n
            .rsplit(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
    }
    if d.contains("NPU") || d.contains("ASCEND") {
        1
    } else {
        0
    }
}
pub fn lookup<'a>(rows: &'a [Value], target: &str) -> Result<&'a Value> {
    let mut matches = rows.iter().filter(|v| {
        !target.is_empty()
            && (text(&v["id"]) == target
                || text(&v["devstage_id"]) == target
                || text(&v["name"]).eq_ignore_ascii_case(target))
    });
    let v = matches.next().context("unknown instance")?;
    ensure!(matches.next().is_none(), "ambiguous instance");
    Ok(v)
}
impl Cloud {
    pub fn new(token: String) -> Result<Self> {
        ensure!(
            !token.is_empty() && token.len() < 8193 && token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid login"
        );
        Ok(Self {
            http: Client::builder()
                .timeout(Duration::from_secs(18))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            token,
        })
    }
    pub async fn profile(&self) -> Result<(String, String)> {
        let v: Value = self
            .http
            .get("https://api.gitcode.com/api/v5/user")
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let id = text(&v["id"]);
        let name = text(&v["login"]);
        ensure!(
            ident(&id)
                && !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "unknown profile"
        );
        Ok((id, name))
    }
    async fn call(&self, method: Method, route: &str, path: &str, data: Value) -> Result<Value> {
        let mut req = self
            .http
            .request(method, format!("{PREFIX}/{route}{API}{path}"))
            .header("access-token", &self.token);
        if !data.is_null() {
            req = req.json(&data)
        }
        let r = req.send().await.context("CANNLab network error")?;
        if !r.status().is_success() && path == "/instances/start" {
            let status = r.status();
            let body = r.json::<Value>().await.unwrap_or_default();
            let code: String = text(&body["error_code"])
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_')
                .take(40)
                .collect();
            bail!("GitCode HTTP {status} {code}")
        }
        ensure!(r.status().is_success(), "GitCode HTTP {}", r.status());
        let obj: Value = r.json().await.context("unexpected CANNLab response")?;
        let code = text(&obj["error_code"]);
        ensure!(
            code == "0000" || code == "0",
            "CANNLab rejected request: {}",
            code.chars().take(40).collect::<String>()
        );
        Ok(obj["result"].clone())
    }
    pub async fn list(&self) -> Result<Vec<Value>> {
        let v = self
            .call(
                Method::GET,
                "vscode",
                "/instances?devenv_type=1",
                Value::Null,
            )
            .await?;
        let a = v["content"].as_array().context("missing inventory")?;
        ensure!(
            text(&v["next_marker"]).is_empty()
                && text(&v["previous_marker"]).is_empty()
                && (v["total"].is_null() || text(&v["total"]) == a.len().to_string()),
            "incomplete inventory"
        );
        let mut seen = std::collections::HashSet::new();
        for r in a {
            let id = text(&r["id"]);
            ensure!(ident(&id) && seen.insert(id), "invalid instance id")
        }
        Ok(a.clone())
    }
    pub async fn power(&self, id: &str, op: &str) -> Result<()> {
        ensure!(
            ident(id) && matches!(op, "start" | "stop"),
            "invalid power command"
        );
        self.call(
            Method::POST,
            "vscode",
            &format!("/instances/{op}"),
            json!({"source":"vscode","devEnvId":id}),
        )
        .await?;
        Ok(())
    }
    pub async fn create(&self, rows: &[Value], stage: &Value, apply: bool) -> Result<Value> {
        let name = stage["name"].as_str().unwrap_or_default().trim();
        ensure!(
            stage["type"] == "Container"
                && !name.is_empty()
                && ["template_id", "image_id", "git"]
                    .iter()
                    .any(|k| !stage[k].is_null())
                && stage.to_string().len() <= 1048576,
            "invalid spec"
        );
        ensure!(
            !rows
                .iter()
                .any(|x| text(&x["name"]).eq_ignore_ascii_case(name)),
            "name already exists"
        );
        if apply {
            self.call(
                Method::POST,
                "vscode",
                "/instances",
                json!({"stage_json":stage.to_string(),"source":"vscode","devenv_type":1}),
            )
            .await?;
        }
        Ok(
            json!({"name":name,"submitted":apply,"note":"创建可能开机并消耗配额。提交请使用 --apply"}),
        )
    }
    pub async fn delete(
        &self,
        all: &[Value],
        v: &Value,
        p: &Policy,
        confirm: &str,
    ) -> Result<Value> {
        let id = text(&v["id"]);
        let pair = v.get("pair_id").context("pair status missing")?;
        ensure!(pair.is_null() || pair.is_string(), "invalid pair");
        let pid = text(pair);
        let mut victims = vec![v];
        if !pid.is_empty() {
            ensure!(ident(&pid), "bad association");
            victims = all.iter().filter(|x| x["pair_id"] == *pair).collect();
            ensure!(victims.len() == 2, "incomplete pair")
        }
        let mut ids = Vec::new();
        for r in victims {
            let n = text(&r["id"]);
            ensure!(p.ids.is_empty() || p.ids.contains(&n), "pair outside grant");
            ensure!(
                matches!(status(r), "STOPPED" | "EXCEPTION"),
                "stop before deleting"
            );
            ids.push(n);
        }
        ids.sort();
        let expected = ids.join(",");
        if !confirm.is_empty() {
            ensure!(expected == confirm, "confirmation mismatch");
            if pid.is_empty() {
                self.call(
                    Method::DELETE,
                    "vscode",
                    "/instances?source=vscode",
                    json!({"devEnvId":id}),
                )
                .await?;
            } else {
                self.call(
                    Method::DELETE,
                    "vscode",
                    &format!("/pairs/{pid}"),
                    Value::Null,
                )
                .await?;
            }
        }
        Ok(json!({"targets":ids,"submitted":!confirm.is_empty(),"confirm":expected}))
    }
    pub async fn identity(&self, id: &str) -> Result<russh::keys::PrivateKey> {
        ensure!(ident(id), "invalid instance");
        let raw = self
            .call(
                Method::GET,
                "vscode",
                &format!("/instances/private-keys/{id}?source=vscode"),
                Value::Null,
            )
            .await?;
        let bytes = STANDARD
            .decode(text(&raw))
            .context("invalid platform identity")?;
        russh::keys::decode_secret_key(std::str::from_utf8(&bytes)?, None)
            .map_err(|_| anyhow!("invalid platform SSH identity"))
    }
    pub async fn tunnel(&self, id: &str) -> Result<tokio::io::DuplexStream> {
        ensure!(ident(id), "invalid instance");
        let path = format!("/{id}/connections");
        let ticket = self
            .call(
                Method::POST,
                id,
                &format!("{path}?source=webide"),
                json!({"source":"webide"}),
            )
            .await?;
        let cid = text(&ticket["connection_id"]);
        ensure!(ident(&cid), "no connection");
        for _ in 0..15 {
            let v = self
                .call(Method::GET, id, &format!("{path}/{cid}"), Value::Null)
                .await?;
            if v["status"] == "CONNECTED" {
                let info = &v["connection_info"];
                let u = Url::parse(&text(&info["url"])).context("bad tunnel address")?;
                let mut dest = Url::parse(&format!(
                    "wss://dev.gitcode.com/api/v1/proxy/{id}/{}",
                    u.path().trim_start_matches('/')
                ))?;
                let src = text(&info["extensions"]["source"]);
                let mut ext = vec![];
                if src.is_empty() {
                    dest.set_query(u.query());
                } else {
                    let n = src.parse::<i64>()?;
                    ensure!((-2147483648..=4294967295).contains(&n), "invalid source");
                    ext.extend((n as u32).to_be_bytes());
                    dest.query_pairs_mut()
                        .extend_pairs(u.query_pairs().filter(|(k, _)| k != "source"))
                        .append_pair("source", &src);
                }
                let mut request = dest
                    .as_str()
                    .into_client_request()
                    .map_err(|_| anyhow!("bad WSS request"))?;
                request
                    .headers_mut()
                    .insert("Sec-WebSocket-Protocol", "devenv".parse()?);
                let (mut ws, _) = connect_async(request)
                    .await
                    .map_err(|_| anyhow!("WSS connection failed"))?;
                let (mut socket, client) = tokio::io::duplex(256 * 1024);
                let ch = Frame {
                    port: 20000 + getrandom::u32().unwrap_or(1) as u16 % 30000,
                    tag: getrandom::u32().unwrap_or(1),
                    ext,
                };
                tokio::spawn(async move {
                    let mut buf = vec![0; 32768];
                    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
                    let mut missed = 0;
                    loop {
                        tokio::select! {
                        n=socket.read(&mut buf)=>{let Ok(n)=n else{break};if ws.send(Message::Binary(ch.pack(&buf[..n],n==0).into())).await.is_err()||n==0{break}}
                        msg=ws.next()=>{missed=0;match msg{
                        Some(Ok(Message::Binary(b)))=>{if let Some(data)=ch.parse(&b){if socket.write_all(data).await.is_err(){break}}else{break}}
                        Some(Ok(Message::Close(_)))|Some(Err(_))|None=>break,_=>{}}}
                        _=heartbeat.tick()=>{missed+=1;if missed>4||ws.send(Message::Ping(Default::default())).await.is_err(){break}}
                        }
                    }
                });
                return Ok(client);
            }
            ensure!(v["status"] != "FAILED", "tunnel rejected");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        bail!("tunnel timed out")
    }
}
pub fn spec(v: &Value, name: &str) -> Value {
    let src = body(v);
    let mut stage = json!({"name":name,"environment_variables":{}});
    for k in [
        "type",
        "username",
        "conditions",
        "template_id",
        "image_id",
        "workspace_folder",
    ] {
        if let Some(x) = src.get(k) {
            stage[k] = x.clone()
        }
    }
    stage
}
struct Frame {
    port: u16,
    tag: u32,
    ext: Vec<u8>,
}
impl Frame {
    fn pack(&self, b: &[u8], close: bool) -> Vec<u8> {
        let h = 16 + self.ext.len();
        let mut v = vec![0; 16];
        v[0] = (h / 4) as u8;
        v[1] = 6;
        v[2..4].copy_from_slice(&((h + b.len()) as u16).to_be_bytes());
        v[7] = 255;
        if close {
            v[4] = 9
        }
        v[8..10].copy_from_slice(&self.port.to_be_bytes());
        v[11] = 22;
        v[12..16].copy_from_slice(&self.tag.to_be_bytes());
        v.extend(&self.ext);
        v.extend(b);
        v
    }
    fn parse<'a>(&self, b: &'a [u8]) -> Option<&'a [u8]> {
        if b.len() < 16 {
            return None;
        }
        let h = b[0] as usize * 4;
        if !(16..=b.len()).contains(&h) || u16::from_be_bytes([b[2], b[3]]) as usize != b.len() {
            return None;
        }
        if b[7] == 0
            || b[8..10] != [0, 22]
            || b[10..12] != self.port.to_be_bytes()
            || b[12..16] != self.tag.to_be_bytes()
        {
            return Some(&[]);
        }
        if b[4..8] != [0, 0, 0, 255] {
            return None;
        }
        Some(&b[h..])
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packet_lengths_and_channel_selection() {
        let f = Frame {
            port: 20000,
            tag: 7,
            ext: vec![1, 2, 3, 4],
        };
        let mut b = f.pack(b"message", false);
        b[8..10].copy_from_slice(&22u16.to_be_bytes());
        b[10..12].copy_from_slice(&f.port.to_be_bytes());
        assert_eq!(f.parse(&b), Some(b"message".as_slice()));
        assert_eq!(f.parse(&b[0..15]), None);
        b[15] = 8;
        assert_eq!(f.parse(&b), Some([].as_slice()));
        b[0] = 80;
        assert_eq!(f.parse(&b), None);
    }
}

#[cfg(test)]
mod previews {
    use super::*;
    #[tokio::test]
    async fn clean_spec_and_duplicate_name() -> Result<()> {
        let cl = Cloud::new("fixture".into())?;
        let original = json!({"id":"node","name":"demo","content":{
            "type":"Container","image_id":"example","environment_variables":{"internal":"omitted"}
        }});
        let mut clean = spec(&original, "new-demo");
        assert_eq!(clean["environment_variables"], json!({}));
        assert_eq!(
            cl.create(std::slice::from_ref(&original), &clean, false)
                .await?["submitted"],
            false
        );
        clean["name"] = json!("DEMO");
        assert!(cl.create(&[original], &clean, false).await.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn paired_deletion_requires_both_stopped_and_in_scope() -> Result<()> {
        let cl = Cloud::new("fixture".into())?;
        let mut rows = vec![
            json!({"id":"two","pair_id":"pair","status":4}),
            json!({"id":"one","pair_id":"pair","status":4}),
        ];
        let mut p = Policy {
            ids: vec!["one".into()],
            ..Default::default()
        };
        assert!(cl.delete(&rows, &rows[1], &p, "").await.is_err());
        p.ids.push("two".into());
        let preview = cl.delete(&rows, &rows[1], &p, "").await?;
        assert_eq!(preview["confirm"], "one,two");
        assert_eq!(preview["submitted"], false);
        rows[0]["status"] = json!(2);
        assert!(cl.delete(&rows, &rows[1], &p, "").await.is_err());
        Ok(())
    }
}
