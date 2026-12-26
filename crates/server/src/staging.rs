//! Immutable job inputs. Code is scoped to account, instance and Linux user.
//! Only validated public package objects are shared between identities.
use crate::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use link::Remote;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Write, path::Path};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

fn digest(h: &str) -> Result<&str> {
    ensure!(
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "invalid sha256"
    );
    Ok(h)
}
fn storage(db: &Db) -> PathBuf {
    db.0.with_file_name("objects")
}
fn scope(t: &Target, n: &str) -> String {
    hash(format!("{}\0{}\0{n}", t.account, t.id).as_bytes())
}
fn save(dir: &Path, key: &str, bytes: &[u8]) -> Result<()> {
    ensure!(hash(bytes) == digest(key)?, "invalid content hash");
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.persist(dir.join(key))?;
    Ok(())
}
fn files(dir: &Path, v: &Value) -> Result<BTreeMap<String, PathBuf>> {
    let mut blobs = BTreeMap::new();
    let mut total = 0;
    let entries = v.as_array().context("manifest expected")?;
    ensure!(entries.len() <= 3000, "too many files");
    for entry in entries {
        ensure!(valid_path(&text(&entry["path"])), "unsafe workspace path");
        for part in entry["chunks"].as_array().context("invalid chunks")? {
            let h = digest(part.as_str().unwrap_or_default())?;
            let path = dir.join(h);
            let size = fs::metadata(&path).context("missing chunk")?.len();
            ensure!(size <= 384 * 1024 && size > 0, "invalid chunk size");
            total += size;
            ensure!(total <= 64 * 1024 * 1024, "workspace exceeds 64 MiB");
            blobs.insert(h.into(), path);
        }
    }
    Ok(blobs)
}
pub fn request(db: &Db, p: &Policy, t: &Target, b: &Value, op: &str) -> Result<Value> {
    let n = text(&b["user"]);
    ensure!(
        p.scope("jobs")
            && p.target(t)
            && p.user(&n)
            && db.users(t)?.iter().any(|u| u.name == n && u.enabled),
        "forbidden"
    );
    let base = storage(db).join(scope(t, &n));
    let dir = base.join("code");
    let key = text(&b["hash"]);
    let owner = if b["shared"] == true { "*" } else { &n };
    let name = text(&b["name"]);
    match op {
        "missing" => {
            let mut missing = vec![];
            for h in b["hashes"].as_array().context("hashes")? {
                let h = digest(h.as_str().unwrap_or_default())?;
                if !dir.join(h).is_file() {
                    missing.push(h)
                }
            }
            Ok(json!(missing))
        }
        "put" => {
            let data = STANDARD.decode(text(&b["data"]))?;
            ensure!(data.len() <= 384 * 1024, "chunk too big");
            save(&dir, &key, &data)?;
            Ok(json!(true))
        }
        "get" => {
            let data = fs::read(dir.join(digest(&key)?)).context("missing output")?;
            Ok(json!(STANDARD.encode(data)))
        }
        "sync" => {
            files(&dir, &b["files"])?;
            let data = serde_json::to_vec(&b["files"])?;
            let id = hash(&data);
            save(&base.join("snapshots"), &id, &data)?;
            Ok(json!({"snapshot":id}))
        }
        "env-list" => Ok(json!(rows(
            &db.conn()?,
            "SELECT name,owner,definition FROM plans WHERE account=? AND instance=? AND owner IN (?,'*') ORDER BY name",
            params![t.account, t.id, n],
            |r| Ok(
                json!({"name":r.get::<_,String>(0)?,"owner":r.get::<_,String>(1)?,"version":hash(r.get::<_,String>(2)?.as_bytes())})
            )
        )?)),
        "env-create" | "env-remove" => {
            ensure!(ident(&name), "invalid environment name");
            ensure!(
                owner != "*" || p.scope("users") && p.users.iter().any(|u| u == "*"),
                "forbidden"
            );
            let definition = &b["definition"];
            if op == "env-create" {
                packages(definition)?;
            }
            db.write(|c|{
 if op=="env-create"{
 c.execute("INSERT OR REPLACE INTO plans VALUES(?,?,?,?,?)",params![t.account,t.id,owner,name,definition.to_string()])?;
 }else{
 ensure!(c.execute("DELETE FROM plans WHERE account=? AND instance=? AND owner=? AND name=?",params![t.account,t.id,owner,name])?==1,"unknown environment");
 }
 audit(c,&p.name,op,t,owner,&name)?;
 Ok(json!({"name":name,"owner":owner,"action":op}))
 })
        }
        _ => bail!("unknown operation"),
    }
}
pub fn snapshot(db: &Db, p: &Policy, t: &Target, n: &str, b: &Value) -> Result<Value> {
    let project = &b["project"];
    let root = scope(t, n);
    let mut v = json!({"scope":root});
    let snapshot = text(&project["snapshot"]);
    if !snapshot.is_empty() {
        let dir = storage(db).join(&root);
        let raw =
            fs::read(dir.join("snapshots").join(digest(&snapshot)?)).context("unknown snapshot")?;
        ensure!(hash(&raw) == snapshot, "snapshot corrupted");
        let f: Value = serde_json::from_slice(&raw)?;
        files(&dir.join("code"), &f)?;
        v["files"] = f;
        v["snapshot"] = json!(snapshot);
    }
    let env = text(&project["env"]);
    if !env.is_empty() {
        ensure!(p.user(n), "forbidden");
        let data:String=db.conn()?.query_row("SELECT definition FROM plans WHERE account=? AND instance=? AND name=? AND owner IN (?,'*') ORDER BY owner=? DESC LIMIT 1",params![t.account,t.id,env,n,n],|r|r.get(0)).context("unknown environment")?;
        v["env"] = serde_json::from_str(&data)?;
        packages(&v["env"])?;
    }
    if let Some(items) = project["outputs"].as_array() {
        ensure!(items.len() <= 64, "too many output roots");
        let out: Vec<_> = items
            .iter()
            .map(|x| {
                text(x)
                    .trim_end_matches('/')
                    .trim_end_matches("/**")
                    .to_owned()
            })
            .collect();
        ensure!(
            out.iter().all(|x| valid_path(x) && !x.starts_with('-')),
            "outputs must be relative files or directories"
        );
        if !out.is_empty() {
            ensure!(v["files"].is_array(), "outputs require workspace");
            v["outputs"] = json!(out);
        }
    }
    Ok(v)
}
pub fn rerun(db: &Db, p: &Policy, t: &Target, id: i64, v: &Value) -> Result<Value> {
    let (n,script,limit,name,spec,authority):(String,String,i64,String,String,String)=db.conn()?.query_row("SELECT username,template,limit_sec,name,manifest,authority FROM jobs JOIN job_specs USING(id) WHERE id=? AND account=? AND instance=? AND interactive=0",params![id,t.account,t.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).context("unknown job")?;
    ensure!(
        p.user(&n) && (p.digest == authority || p.scope("users") || p.users.contains(&n)),
        "forbidden"
    );
    let old: Value = serde_json::from_str(&spec)?;
    ensure!(old["scope"] == scope(t, &n), "wrong scope");
    scheduler::enqueue(
        db,
        p,
        t,
        v,
        &json!({"user":n,"name":name,"script":script,"limit":limit}),
        Some(old),
    )
}
pub fn outputs(c: &Connection, id: i64) -> Result<Value> {
    let (n, s): (String, String) = c
        .query_row(
            "SELECT username,outputs FROM jobs JOIN job_specs USING(id) WHERE id=? AND finished>0",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .context("job has not finished")?;
    Ok(json!({"user":n,"files":serde_json::from_str::<Value>(&s)?}))
}
pub fn error(db: &Db, id: i64, msg: &str) -> Result<()> {
    db.conn()?.execute(
        "UPDATE jobs SET log=? WHERE id=?",
        params![format!("{msg}\n"), id],
    )?;
    Ok(())
}
struct Package {
    url: String,
    sha: String,
    file: String,
}
fn packages(v: &Value) -> Result<Vec<Package>> {
    let arm = match text(&v["platform"]).as_str() {
        "linux-aarch64" => true,
        "linux-64" => false,
        _ => bail!("expected linux-aarch64 or linux-64"),
    };
    let mut result = vec![];
    let mut seen = HashMap::new();
    for p in v["packages"].as_array().context("packages required")? {
        let url = text(&p["url"]);
        let u = reqwest::Url::parse(&url)?;
        let host = u.host_str().unwrap_or_default();
        ensure!(
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.port().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && matches!(
                    host,
                    "files.pythonhosted.org" | "conda.anaconda.org" | "repo.huaweicloud.com"
                ),
            "unsupported package URL"
        );
        let file = u.path().rsplit('/').next().unwrap_or_default().to_owned();
        ensure!(
            !file.starts_with('-')
                && file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                && (file.ends_with(".whl")
                    || file.ends_with(".conda")
                    || file.ends_with(".tar.bz2")),
            "invalid package name"
        );
        let sha = digest(p["sha256"].as_str().unwrap_or_default())?.to_string();
        if let Some(prev) = seen.insert(file.clone(), sha.clone()) {
            ensure!(prev == sha, "filename collision");
            continue;
        }
        result.push(Package { url, sha, file });
    }
    ensure!(result.len() <= 1024, "too many packages");
    if v["pixi"].is_string() {
        ensure!(ident(&text(&v["environment"])), "invalid Pixi environment");
        let (arch, sha) = if arm {
            (
                "aarch64",
                "d30d089b12d00802d01cb5c87a5a74b2259feee045b4fef75956249910c08f34",
            )
        } else {
            (
                "x86_64",
                "8b101f60fcd7a3792e5788f92477f9e5d77ab7aa57f30ab25e244fbf7bac6aa7",
            )
        };
        result.push(Package{url:format!("https://github.com/prefix-dev/pixi/releases/download/v0.87.0/pixi-{arch}-unknown-linux-musl.tar.gz"),sha:sha.into(),file:"pixi.tar.gz".into()});
    }
    if v["uv"].is_string() || v["venv"] == true {
        let (arch, sha) = if arm {
            (
                "aarch64",
                "8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef",
            )
        } else {
            (
                "x86_64",
                "5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9",
            )
        };
        result.push(Package{url:format!("https://github.com/astral-sh/uv/releases/download/0.14.0/uv-{arch}-unknown-linux-gnu.tar.gz"),sha:sha.into(),file:"uv.tar.gz".into()});
    }
    Ok(result)
}
async fn download(client: &reqwest::Client, dir: &Path, p: &Package) -> Result<()> {
    let dest = dir.join(&p.sha);
    if dest.is_file() {
        let path = dest.clone();
        let h = tokio::task::spawn_blocking(move || -> Result<String> {
            let mut f = fs::File::open(path)?;
            let mut d = Sha256::new();
            std::io::copy(&mut f, &mut d)?;
            Ok(format!("{:x}", d.finalize()))
        })
        .await??;
        if h == p.sha {
            return Ok(());
        }
    }
    let tmp = tempfile::NamedTempFile::new_in(dir)?;
    let mut file = tokio::fs::File::from_std(tmp.reopen()?);
    let mut r = client.get(&p.url).send().await?.error_for_status()?;
    let mut hash = Sha256::new();
    let mut count = 0usize;
    while let Some(part) = r.chunk().await? {
        count += part.len();
        ensure!(count <= 4 * 1024 * 1024 * 1024usize, "package too large");
        hash.update(&part);
        file.write_all(&part).await?;
    }
    file.flush().await?;
    ensure!(
        format!("{:x}", hash.finalize()) == p.sha,
        "package checksum mismatch"
    );
    tmp.persist(dest)?;
    Ok(())
}
fn pending(db: &Db, id: i64) -> Result<bool> {
    Ok(db.conn()?.query_row("SELECT EXISTS(SELECT 1 FROM jobs j JOIN grants g ON j.authority=g.digest WHERE j.id=? AND j.cancel=0 AND j.finished=0 AND g.expires>?)",params![id,now()],|r|r.get(0))?)
}
pub async fn prepare(db: &Db, id: i64, v: &Value) -> Result<()> {
    let policy = reqwest::redirect::Policy::custom(|a| {
        let host = a.url().host_str().unwrap_or_default();
        if a.previous().len() < 4
            && a.url().scheme() == "https"
            && matches!(
                host,
                "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
                    | "github.com"
                    | "repo.huaweicloud.com"
                    | "files.pythonhosted.org"
                    | "conda.anaconda.org"
            )
        {
            a.follow()
        } else {
            a.stop()
        }
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(1800))
        .connect_timeout(Duration::from_secs(12))
        .redirect(policy)
        .build()?;
    let dir = storage(db).join("packages");
    fs::create_dir_all(&dir)?;
    use futures_util::{StreamExt, TryStreamExt, stream};
    let items = packages(&v["env"])?;

    let mut jobs = stream::iter(items)
        .map(|p| {
            let client = &client;
            let dir = &dir;
            async move {
                for retry in 0..2 {
                    if download(client, dir, &p).await.is_ok() {
                        return Ok(());
                    }
                    if retry == 0 {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
                error(db, id, &format!("Download or checksum failed: {}", p.file))?;
                Err(anyhow!("package unavailable"))
            }
        })
        .buffer_unordered(4);
    loop {
        tokio::select! {
        next=jobs.try_next()=>if next?.is_none(){break},
        _=tokio::time::sleep(Duration::from_secs(2))=>ensure!(pending(db,id)?,"cancelled")
        }
    }
    error(db, id, "")?;
    Ok(())
}

// All data arriving at the instance is unpacked as the target unprivileged user.
async fn shell(up: &Remote, u: &User, script: &str, data: &[u8]) -> Result<Vec<u8>> {
    let cmd = up.command(u, "exec", &format!("set -eo pipefail; umask 077; {script}"))?;
    let out = timeout(Duration::from_secs(180), up.run(&cmd, data)).await??;
    ensure!(!out.truncated, "remote output limit exceeded");
    out.checked()
}
async fn send(up: &Remote, u: &User, archive: &Path) -> Result<()> {
    let cmd=up.command(u,"exec","set -eo pipefail; umask 077; cd .cache/cannlab/objects; zstd -dc | tar --no-same-owner -xf -")?;
    let mut ch = up.ssh.channel_open_session().await?;
    ch.exec(true, cmd).await?;
    ch.data(tokio::fs::File::open(archive).await?).await?;
    ch.eof().await?;
    while let Some(msg) = ch.wait().await {
        if let russh::ChannelMsg::ExitStatus { exit_status } = msg {
            ensure!(exit_status == 0, "archive unpack failed");
            return Ok(());
        }
    }
    bail!("archive transfer interrupted")
}
async fn transfer(
    up: &Remote,
    u: &User,
    db: &Db,
    objects: BTreeMap<String, PathBuf>,
    packages: &[Package],
) -> Result<()> {
    if objects.is_empty() {
        return Ok(());
    }
    let hashes = objects.keys().cloned().collect::<Vec<_>>().join("\n") + "\n";
    let check = r#"mkdir -p .cache/cannlab/objects; cd .cache/cannlab/objects
while read -r h; do if ! test -f "$h" || ! echo "$h  $h" | sha256sum -c --status - ;then echo "$h"; fi; done"#;
    let absent = String::from_utf8(shell(up, u, check, hashes.as_bytes()).await?)?;
    if absent.is_empty() {
        return Ok(());
    }
    let root = storage(db);
    let temp = tempfile::tempdir_in(&root)?;
    let dir = temp.path().join("parts");
    fs::create_dir(&dir)?;
    let mut count = 0;
    for h in absent.lines() {
        let src = objects.get(digest(h)?).context("invalid missing list")?;
        if let Some(p) = packages.iter().find(|p| {
            p.sha == h
                && p.url.starts_with("https://repo.huaweicloud.com/ascend/")
                && p.file.starts_with("ascend-cann-")
        }) {
            let direct = format!(
                "cd .cache/cannlab/objects; curl -q -fSs --connect-timeout 4 --speed-limit 131072 --speed-time 10 --max-time 600 {} -o {h}.tmp && echo '{h}  {h}.tmp' | sha256sum -c --status - && mv {h}.tmp {h}",
                quote(&p.url)
            );
            if timeout(
                Duration::from_secs(610),
                up.run(&up.command(u, "exec", &direct)?, &[]),
            )
            .await
            .is_ok_and(|r| r.is_ok_and(|r| r.code == 0))
            {
                continue;
            }
        }
        fs::hard_link(src, dir.join(h))?;
        count += 1;
    }
    if count > 0 {
        let archive = temp.path().join("bundle.tar.zst");
        let status = Command::new("tar")
            .env("ZSTD_CLEVEL", "1")
            .args(["--zstd", "-cf"])
            .arg(&archive)
            .arg("-C")
            .arg(dir)
            .arg(".")
            .kill_on_drop(true)
            .status()
            .await?;
        ensure!(status.success(), "compression failed");
        timeout(Duration::from_secs(1800), send(up, u, &archive)).await??;
    }
    ensure!(
        shell(up, u, check, absent.as_bytes()).await?.is_empty(),
        "remote content verification failed"
    );
    Ok(())
}
fn env_commands(v: &Value, packages: &[Package], home: &str) -> Result<(String, String)> {
    let platform = text(&v["platform"]);
    let arch = if platform == "linux-aarch64" {
        "aarch64"
    } else {
        "x86_64"
    };
    let env = hash(v.to_string().as_bytes());
    let base = format!("{home}/.cache/cannlab/envs/{env}");
    let mut start = format!("export CANNLAB_ENV={base}\nexport PATH={base}/bin:$PATH\n");
    let mut setup = format!(
        "test \"$(uname -m)\" = {arch}\nif test -f {base}/.ready; then exit 0; fi\nmkdir -p {base}/bin {base}/packages; cd {base}\n"
    );
    let mut lock = text(&v["pixi"]);
    for pkg in packages {
        let h = &pkg.sha;
        let file = &pkg.file;
        let link = format!("{base}/packages/{file}");
        setup.push_str(&format!(
            "ln -sf {home}/.cache/cannlab/objects/{h} {link}\n"
        ));
        if lock.contains(&pkg.url) {
            let subdir = if pkg.url.contains("/noarch/") {
                "noarch"
            } else {
                &platform
            };
            if file.ends_with(".conda") || file.ends_with(".tar.bz2") {
                let header = format!("\n- conda: {}\n", pkg.url);
                if let Some((_, tail)) = lock.split_once(&header)
                    && !tail
                        .split("\n- ")
                        .next()
                        .unwrap_or_default()
                        .contains("  subdir: ")
                {
                    lock = lock.replace(&header, &format!("{header}  subdir: {subdir}\n"));
                }
            }
            lock = lock.replace(&pkg.url, &format!("file://{link}"));
        }
    }
    if v["pixi"].is_string() {
        let name = text(&v["environment"]);
        ensure!(ident(&name), "invalid environment");
        let prefix = format!("{base}/.pixi/envs/{name}");
        let manifest = format!(
            "[workspace]\nname=\"cannlab\"\nchannels=[\"conda-forge\"]\nplatforms=[\"{platform}\"]\n[environments]\n{name} = []\n"
        );
        setup.push_str(&format!("tar -xzf packages/pixi.tar.gz -C bin pixi\nprintf %s {} >pixi.toml\nprintf %s {} >pixi.lock\nbin/pixi install --frozen -e {name}\n",quote(&manifest),quote(&lock)));
        start.push_str(&format!("export CONDA_PREFIX={prefix}\nexport PATH={prefix}/bin:$PATH\nexport LD_LIBRARY_PATH={prefix}/lib:${{LD_LIBRARY_PATH:-}}\nif test -d {prefix}/Ascend/cann; then\nexport ASCEND_HOME_PATH={prefix}/Ascend/cann ASCEND_TOOLKIT_HOME={prefix}/Ascend/cann ASCEND_OPP_PATH={prefix}/Ascend/cann/opp ASCEND_AICPU_PATH={prefix}/Ascend/cann\nexport PATH=$ASCEND_HOME_PATH/bin:$ASCEND_HOME_PATH/tools/ccec_compiler/bin:$PATH LD_LIBRARY_PATH=$ASCEND_HOME_PATH/lib64:$ASCEND_HOME_PATH/lib64/plugin/opskernel:$LD_LIBRARY_PATH PYTHONPATH=$ASCEND_HOME_PATH/python/site-packages:$ASCEND_HOME_PATH/opp/built-in/op_impl/ai_core/tbe\nfi\n"));
    }
    if v["uv"].is_string() || v["venv"] == true {
        setup.push_str(&start);
        setup.push_str("tar -xzf packages/uv.tar.gz -C bin --strip-components=1 --wildcards '*/uv'\nexport UV_OFFLINE=1 UV_PYTHON_DOWNLOADS=never\nbin/uv venv --clear --python \"$(command -v python3)\" .venv\nif compgen -G 'packages/*.whl' >/dev/null;then bin/uv pip install --python .venv/bin/python --no-index --no-deps packages/*.whl;fi\n");
        start.push_str(&format!(
            "export PATH={base}/.venv/bin:$PATH VIRTUAL_ENV={base}/.venv\n"
        ));
    }
    setup.push_str("touch .ready\n");
    Ok((setup, start))
}
pub async fn install(
    up: &Remote,
    db: &Db,
    spec: &Value,
    run: &str,
    u: &User,
    script: &str,
    id: i64,
) -> Result<String> {
    if !spec["files"].is_array() && !spec["env"].is_object() {
        return Ok(script.into());
    }
    ensure!(ident(run) && login(&u.name), "invalid target");
    let base = storage(db);
    let home = format!("/home/{}", u.name);
    let mut objects = if spec["files"].is_array() {
        files(
            &base.join(digest(&text(&spec["scope"]))?).join("code"),
            &spec["files"],
        )?
    } else {
        BTreeMap::new()
    };
    let env = &spec["env"];
    let packages = if env.is_object() {
        packages(env)?
    } else {
        vec![]
    };
    for pkg in &packages {
        objects.insert(pkg.sha.clone(), base.join("packages").join(&pkg.sha));
    }
    let prepare = async {
        transfer(up, u, db, objects, &packages).await?;
        let mut prefix = String::new();
        if env.is_object() {
            let (setup, activate) = env_commands(env, &packages, &home)?;
            shell(up, u, "/bin/bash -es -o pipefail", setup.as_bytes())
                .await
                .context("offline environment installation failed")?;
            prefix.push_str(&activate);
        }
        if let Some(list) = spec["files"].as_array() {
            let dir = format!("{home}/.cannlab/jobs/{run}");
            let mut setup = format!("umask 077\nmkdir -p {dir}\ncd {dir}\n");
            for item in list {
                let path = text(&item["path"]);
                ensure!(valid_path(&path), "invalid path");
                let dest = quote(&format!("./{path}"));
                let parent = quote(
                    Path::new(&path)
                        .parent()
                        .and_then(Path::to_str)
                        .unwrap_or_default(),
                );
                if parent != "''" {
                    setup.push_str(&format!("mkdir -p -- {parent}\n"))
                }
                setup.push_str(&format!(": > {dest}\n"));
                for chunk in item["chunks"].as_array().context("invalid chunk list")? {
                    let h = digest(chunk.as_str().unwrap_or_default())?;
                    setup.push_str(&format!(
                        "cat {home}/.cache/cannlab/objects/{h} >> {dest}\n"
                    ));
                }
                if item["executable"] == true {
                    setup.push_str(&format!("chmod 700 {dest}\n"))
                }
            }
            shell(up, u, "/bin/bash -es", setup.as_bytes())
                .await
                .context("workspace unpack failed")?;
            prefix.push_str(&format!("cd {dir} || exit 1\n"));
        }
        Ok::<_, anyhow::Error>(format!("{prefix}{script}"))
    };
    tokio::pin!(prepare);
    loop {
        tokio::select! {
        r=&mut prepare=>return r,
        _=tokio::time::sleep(Duration::from_secs(2))=>ensure!(pending(db,id)?,"cancelled")
        }
    }
}
pub async fn collect(
    up: &Remote,
    db: &Db,
    id: i64,
    spec: &Value,
    run: &str,
    user: &str,
    t: &Target,
) -> Result<()> {
    let Some(roots) = spec["outputs"].as_array() else {
        return Ok(());
    };
    let u = db
        .users(t)?
        .into_iter()
        .find(|u| u.name == user && u.enabled)
        .context("inactive user")?;
    ensure!(ident(run), "invalid run id");
    let cd = format!("cd .cannlab/jobs/{run}");
    let args = roots
        .iter()
        .map(|s| quote(&format!("./{}", text(s))))
        .collect::<Vec<_>>()
        .join(" ");
    let list=shell(up,&u,&format!("{cd}; for p in {args};do if test -e \"$p\";then find -P \"$p\" -type f -printf '%s %p\\0';fi;done"),&[]).await?;
    let mut files = vec![];
    let mut total = 0u64;
    let dir = storage(db).join(scope(t, user)).join("code");
    for rec in list.split(|b| *b == 0).filter(|x| !x.is_empty()) {
        let (len, path) = std::str::from_utf8(rec)?
            .split_once(" ./")
            .context("bad output")?;
        let size = len.parse::<u64>()?;
        total = total.checked_add(size).context("too much output")?;
        ensure!(
            total <= 64 * 1024 * 1024 && files.len() < 3000 && valid_path(path),
            "output limit or invalid path"
        );
        let mut chunks = vec![];
        for i in 0..size.div_ceil(393216) {
            let data = shell(
                up,
                &u,
                &format!(
                    "{cd};dd if={} bs=393216 count=1 skip={i} status=none",
                    quote(path)
                ),
                &[],
            )
            .await?;
            ensure!(
                data.len() as u64 == (size - i * 393216).min(393216),
                "output changed"
            );
            let h = hash(&data);
            save(&dir, &h, &data)?;
            chunks.push(h);
        }
        files.push(json!({"path":path,"chunks":chunks}));
    }
    db.conn()?.execute(
        "UPDATE job_specs SET outputs=? WHERE id=?",
        params![json!(files).to_string(), id],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_scopes_and_integrity() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = Db::init(tmp.path().into())?;
        let t = Target::new("account", "instance");
        let mut p = Policy {
            name: "test".into(),
            users: strings("alice"),
            accounts: strings("account"),
            scopes: strings("jobs"),
            ..Default::default()
        };
        for n in ["alice", "bob"] {
            db.change_user(&t, "local", "add", n)?;
        }
        let key = hash(b"sample");
        let input = json!({"user":"alice","hash":key,"data":STANDARD.encode(b"sample")});
        request(&db, &p, &t, &input, "put")?;
        let bad = json!({"user":"alice","files":[{"path":"../outside","chunks":[key]}]});
        assert!(request(&db, &p, &t, &bad, "sync").is_err());
        let spec = json!({"user":"alice","files":[{"path":"a/train.py","chunks":[key]}]});
        let stored = request(&db, &p, &t, &spec, "sync")?;
        let b = json!({"project":stored});
        let frozen = snapshot(&db, &p, &t, "alice", &b)?;
        assert_eq!(frozen["files"], spec["files"]);
        p.users = strings("bob");
        assert!(request(&db, &p, &t, &input, "get").is_err());
        assert!(snapshot(&db, &p, &t, "bob", &b).is_err());
        assert!(request(&db, &p, &t, &json!({"user":"bob","hash":key}), "get").is_err());
        Ok(())
    }
    #[test]
    fn validate_pins_and_targets() {
        for url in [
            "http://files.pythonhosted.org/a.whl",
            "https://localhost/a.whl",
            "https://files.pythonhosted.org/a.sh",
            "https://files.pythonhosted.org/a.whl?token=test",
        ] {
            assert!(packages(&json!({"platform":"linux-aarch64","packages":[{"url":url,"sha256":hash(b"data")}]})).is_err())
        }
    }
    #[test]
    fn preserve_existing_subdir() -> Result<()> {
        let url = "https://conda.anaconda.org/conda-forge/linux-aarch64/item.conda";
        let v = json!({"platform":"linux-aarch64","packages":[{"url":url,"sha256":hash(b"data")}],"environment":"lab","pixi":format!("packages:\n- conda: {url}\n  subdir: linux-aarch64\n  size: 4\n")});
        let (s, _) = env_commands(&v, &packages(&v)?, "/home/alice")?;
        assert_eq!(s.matches("subdir: linux-aarch64").count(), 1);
        Ok(())
    }
    #[test]
    fn pinned_environment_uses_local_conda_files() -> Result<()> {
        let url = "https://conda.anaconda.org/conda-forge/linux-aarch64/item.conda";
        let env = json!({"platform":"linux-aarch64","packages":[{"url":url,"sha256":hash(b"data")}],"environment":"lab","pixi":format!("packages:\n- conda: {url}\n  size: 4\n")});
        let list = packages(&env)?;
        let (s, _) = env_commands(&env, &list, "/home/alice")?;
        assert!(
            s.contains("file:///home/alice/")
                && s.contains("subdir: linux-aarch64")
                && !s.contains(url)
        );
        Ok(())
    }
}
