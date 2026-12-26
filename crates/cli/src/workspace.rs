use super::*;
use clap::Args;
use ignore::{WalkBuilder, gitignore::GitignoreBuilder};
#[derive(Args, Default)]
pub struct Project {
    /// Upload the directory, respecting .gitignore and .cannlabignore.
    #[arg(long, conflicts_with = "snapshot")]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub snapshot: Option<String>,
    #[arg(long = "env")]
    pub environment: Option<String>,
    /// Return a relative file or directory (repeatable).
    #[arg(long = "output")]
    pub outputs: Vec<String>,
}
pub fn parse(path: &Path) -> Result<Value> {
    let s = read_limited(fs::File::open(path)?, 1000000)?;
    Ok(serde_json::to_value(s.parse::<toml::Table>()?)?)
}
pub fn init() -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open("cannlab.toml")?;
    f.write_all(
        br#"[workspace]
exclude = ["data/", "models/", "results/"]

[environment]
# name = "training"

[outputs]
include = ["results/"]
"#,
    )?;
    Ok(())
}
fn skip(p: &Path) -> bool {
    p.iter().any(|s| {
        let f = s.to_string_lossy().to_ascii_lowercase();
        matches!(
            f.as_str(),
            ".git"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".docker"
                | ".config"
                | ".kube"
                | ".venv"
                | ".pixi"
                | ".cache"
                | "target"
                | "node_modules"
                | "build"
                | "__pycache__"
                | "id_rsa"
                | "id_ed25519"
                | "credentials.json"
                | "auth.json"
        ) || f.starts_with(".env")
            || [".key", ".pem", ".p12", ".pfx"]
                .iter()
                .any(|e| f.ends_with(e))
    })
}
pub fn plan(
    path: &Path,
    blocked: &[Value],
) -> Result<(Value, std::collections::BTreeMap<String, Vec<u8>>)> {
    let path = path.canonicalize()?;
    ensure!(
        path.is_dir() && path != home()?.canonicalize()? && path.parent().is_some(),
        "choose a project subdirectory"
    );
    let mut g = GitignoreBuilder::new(&path);
    for x in blocked {
        g.add_line(None, x.as_str().context("invalid exclude")?)?;
    }
    let g = g.build()?;
    let mut files = vec![];
    let mut blobs = std::collections::BTreeMap::new();
    let mut total = 0;
    for e in WalkBuilder::new(&path)
        .hidden(true)
        .require_git(false)
        .follow_links(false)
        .add_custom_ignore_filename(".cannlabignore")
        .filter_entry({
            let base = path.clone();
            move |e| e.path().strip_prefix(&base).is_ok_and(|p| !skip(p))
        })
        .build()
    {
        let e = e?;
        if !e.file_type().is_some_and(|f| f.is_file()) {
            continue;
        }
        let rel = e.path().strip_prefix(&path)?;
        if g.matched_path_or_any_parents(rel, false).is_ignore() {
            continue;
        }
        let meta = fs::symlink_metadata(e.path())?;
        ensure!(meta.is_file(), "file changed");
        total += meta.len();
        ensure!(
            total <= 64 * 1024 * 1024 && files.len() < 3000,
            "workspace limit 64 MiB / 3000 files; use .cannlabignore"
        );
        let name = rel
            .to_str()
            .context("UTF-8 path required")?
            .replace('\\', "/");
        ensure!(valid_path(&name), "invalid relative path");
        let mut parts = vec![];
        for buf in fs::read(e.path())?.chunks(384 * 1024) {
            let digest = format!("{:x}", Sha256::digest(buf));
            parts.push(digest.clone());
            blobs.entry(digest).or_insert_with(|| buf.to_vec());
        }
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = name.ends_with(".sh");
        files.push(json!({"path":name,"chunks":parts,"executable":executable}));
    }
    files.sort_by(|a, b| txt(&a["path"]).cmp(txt(&b["path"])));
    Ok((Value::Array(files), blobs))
}
impl Project {
    pub async fn stage(&self, c: &Client, jobs: &str, user: &str) -> Result<Value> {
        let dir = self.workspace.clone().or_else(|| {
            (self.snapshot.is_none() && Path::new("cannlab.toml").is_file())
                .then(|| PathBuf::from("."))
        });
        let mut result =
            json!({"snapshot":self.snapshot,"env":self.environment,"outputs":self.outputs});
        if let Some(root) = dir {
            let cfg = root.join("cannlab.toml");
            let config = if cfg.exists() {
                ensure!(!cfg.is_symlink(), "symlink config");
                parse(&cfg)?
            } else {
                Value::Null
            };
            if self.environment.is_none() {
                result["env"] = config["environment"]["name"].clone()
            }
            if self.outputs.is_empty() && config["outputs"]["include"].is_array() {
                result["outputs"] = config["outputs"]["include"].clone()
            }
            let (files, blobs) = plan(
                &root,
                config["workspace"]["exclude"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
            )?;
            let missing=c.call(jobs,Some(json!({"action":"missing","user":user,"hashes":blobs.keys().collect::<Vec<_>>()}))).await?;
            for x in missing.as_array().context("server requires v4.1")? {
                let data = blobs.get(txt(x)).context("unknown digest")?;
                c.call(
                    jobs,
                    Some(json!({"action":"put","user":user,"hash":x,"data":STANDARD.encode(data)})),
                )
                .await?;
            }
            let snap = c
                .call(
                    jobs,
                    Some(json!({"action":"sync","user":user,"files":files})),
                )
                .await?;
            eprintln!(
                "snapshot {} · {} files · {} new chunks",
                txt(&snap["snapshot"]),
                files.as_array().unwrap().len(),
                missing.as_array().unwrap().len()
            );
            result["snapshot"] = snap["snapshot"].clone();
        }
        Ok(result)
    }
}
pub async fn pull(c: &Client, jobs: &str, id: i64, to: Option<PathBuf>) -> Result<()> {
    let manifest = c
        .call(jobs, Some(json!({"action":"outputs","id":id})))
        .await?;
    let dir = to.unwrap_or_else(|| PathBuf::from(format!("results-{id}")));
    let files = manifest["files"]
        .as_array()
        .context("outputs unavailable")?;
    ensure!(!files.is_empty(), "no outputs");
    fs::create_dir(&dir).context("choose a new directory")?;
    for f in files {
        let name = txt(&f["path"]);
        ensure!(valid_path(name), "invalid output path");
        let dst = dir.join(name);
        fs::create_dir_all(dst.parent().unwrap())?;
        let mut out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&dst)?;
        for h in f["chunks"].as_array().context("missing chunks")? {
            let blob = c
                .call(
                    jobs,
                    Some(json!({"action":"get","user":manifest["user"],"hash":h})),
                )
                .await?;
            let data = STANDARD.decode(txt(&blob))?;
            ensure!(
                format!("{:x}", Sha256::digest(&data)) == txt(h),
                "digest mismatch"
            );
            out.write_all(&data)?;
        }
    }
    println!("{}", dir.display());
    Ok(())
}

pub fn environment(path: &Path) -> Result<Value> {
    let mut v = parse(path)?;
    let dir = path.parent().unwrap();
    let platform = v["platform"]
        .as_str()
        .unwrap_or("linux-aarch64")
        .to_string();
    v["platform"] = json!(platform);
    let mut packages = v["packages"].as_array().cloned().unwrap_or_default();
    if let Some(file) = v["pixi"].as_str() {
        let lock = read_limited(fs::File::open(dir.join(file))?, 800000)?;
        let doc: Value = serde_yaml_ng::from_str(&lock)?;
        let e = v["environment"].as_str().unwrap_or("default").to_string();
        let wanted = doc["environments"][&e]["packages"][&platform]
            .as_array()
            .context("missing Pixi platform or environment")?;
        for p in wanted {
            let url = p
                .get("conda")
                .or(p.get("pypi"))
                .and_then(Value::as_str)
                .context("expected pinned Pixi URL")?;
            let data = doc["packages"]
                .as_array()
                .context("missing Pixi package index")?
                .iter()
                .find(|r| r["conda"] == url || r["pypi"] == url)
                .context("lock entry missing")?;
            packages.push(json!({"url":url,"sha256":data["sha256"]}));
        }
        v["pixi"] = json!(lock);
        v["environment"] = json!(e);
    }
    if let Some(file) = v["uv"].as_str() {
        let lock = read_limited(fs::File::open(dir.join(file))?, 800000)?;
        let doc = serde_json::to_value(lock.parse::<toml::Table>()?)?;
        let arch = if platform == "linux-aarch64" {
            "aarch64"
        } else {
            "x86_64"
        };
        let cp = v["abi"].as_str().unwrap_or("cp312");
        for p in doc["package"].as_array().context("missing uv packages")? {
            if p["source"]["virtual"].is_string() || p["source"]["editable"].is_string() {
                continue;
            }
            let wheels = p["wheels"]
                .as_array()
                .context("only prebuilt wheels are supported")?;
            let wheel = wheels
                .iter()
                .find(|w| {
                    let url = txt(&w["url"]);
                    url.ends_with("-none-any.whl")
                        || (url.contains("manylinux")
                            && url.ends_with(&format!("_{arch}.whl"))
                            && (url.contains(&format!("-{cp}-"))
                                || url.contains("-py3-none-")
                                || url.contains("-abi3-")
                                    && url
                                        .split('-')
                                        .rev()
                                        .nth(2)
                                        .and_then(|t| t.strip_prefix("cp"))
                                        .and_then(|t| t.parse::<u32>().ok())
                                        .is_some_and(|x| {
                                            x <= cp
                                                .trim_start_matches("cp")
                                                .parse()
                                                .unwrap_or_default()
                                        })))
                })
                .with_context(|| format!("no compatible wheel for {}", txt(&p["name"])))?;
            packages.push(json!({"url":wheel["url"],"sha256":txt(&wheel["hash"]).trim_start_matches("sha256:")}));
        }
        v["uv"] = json!(lock);
    }
    v["packages"] = json!(packages);
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_secrets_and_traversal() {
        for s in [
            ".env",
            "a/.ssh/id_ed25519",
            "env/key.pem",
            "target/release/secret",
            ".venv/abc",
        ] {
            assert!(skip(Path::new(s)))
        }
        for s in ["dir/../b", "/tmp/hello", "a//b", "C:\\test", "./job"] {
            assert!(!valid_path(s))
        }
        assert!(valid_path("src/训练.py"));
    }
}
