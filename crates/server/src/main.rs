use anyhow::{Context, Result, anyhow, bail, ensure};
use cannlab_core::*;
use cloud::*;
use db::*;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    env,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
mod admin;
mod api;
mod cloud;
mod db;
mod gateway;
mod link;
mod scheduler;

#[derive(Clone)]
struct App {
    db: Db,
    busy: Arc<Mutex<HashMap<Target, usize>>>,
    exclusive: Arc<Mutex<HashSet<Target>>>,
    idle: i64,
}
struct Activity(App, Target);
impl Drop for Activity {
    fn drop(&mut self) {
        let mut map = self.0.busy.lock().unwrap();
        if let Some(n) = map.get_mut(&self.1) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.1);
                let t = &self.1;
                let _ = self.0.db.conn().and_then(|c| {
                    Ok(c.execute(
                        "UPDATE power SET idle=0 WHERE account=? AND instance=? AND phase='ON'",
                        params![t.account, t.id],
                    )?)
                });
            }
        }
    }
}
impl App {
    fn new(db: Db) -> Self {
        Self {
            db,
            busy: Default::default(),
            exclusive: Default::default(),
            idle: env::var("CANNLAB_IDLE_SECONDS")
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(180)
                .clamp(15, 86400),
        }
    }
    fn enter(&self, t: &Target) -> Result<Activity> {
        let mut map = self.busy.lock().unwrap();
        ensure!(
            !self.exclusive.lock().unwrap().contains(t),
            "instance reserved by scheduler"
        );
        ensure!(
            !scheduler::blocked(&self.db, t)?,
            "instance reserved by scheduler"
        );
        *map.entry(t.clone()).or_default() += 1;
        Ok(Activity(self.clone(), t.clone()))
    }
    fn cloud(&self, a: &str) -> Result<Cloud> {
        Cloud::new(self.db.token(a)?)
    }
}
#[tokio::main]
async fn main() {
    if let Err(e) = admin::run().await {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
