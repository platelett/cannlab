PRAGMA busy_timeout=5000;
PRAGMA secure_delete=ON;
CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),active TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,login TEXT UNIQUE COLLATE NOCASE,token TEXT,temp TEXT,host INTEGER);
CREATE TABLE IF NOT EXISTS ports(port INTEGER PRIMARY KEY,account TEXT,instance TEXT,manager TEXT,name TEXT,UNIQUE(account,instance));
CREATE TABLE IF NOT EXISTS grants(name TEXT PRIMARY KEY,digest TEXT UNIQUE,expires INTEGER,accounts TEXT,instances TEXT,scopes TEXT,users TEXT);
CREATE TABLE IF NOT EXISTS users(account TEXT,instance TEXT,name TEXT,uid INTEGER,gid INTEGER,enabled INTEGER,PRIMARY KEY(account,instance,name),UNIQUE(account,instance,uid),UNIQUE(account,instance,gid));
CREATE TABLE IF NOT EXISTS public_keys(account TEXT,instance TEXT,username TEXT,label TEXT,fp TEXT,serial TEXT UNIQUE,PRIMARY KEY(account,instance,username,label),UNIQUE(account,instance,username,fp));
CREATE TABLE IF NOT EXISTS instances(account TEXT,instance TEXT,revision INTEGER,state TEXT,checked INTEGER,detail TEXT,PRIMARY KEY(account,instance));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at INTEGER,actor TEXT,action TEXT,account TEXT,instance TEXT,username TEXT,result TEXT);
CREATE TABLE IF NOT EXISTS jobs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT UNIQUE NOT NULL,
 account TEXT NOT NULL, instance TEXT NOT NULL, username TEXT NOT NULL,
 actor TEXT NOT NULL, authority TEXT NOT NULL, name TEXT NOT NULL, script TEXT NOT NULL,
 limit_sec INTEGER NOT NULL, state TEXT NOT NULL, queued INTEGER NOT NULL,
 started INTEGER NOT NULL DEFAULT 0, finished INTEGER NOT NULL DEFAULT 0,
 code INTEGER, log TEXT NOT NULL DEFAULT '', cancel INTEGER NOT NULL DEFAULT 0,
 cards INTEGER NOT NULL DEFAULT 1, attempts INTEGER NOT NULL DEFAULT 0, changed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS queue_idx ON jobs(account,instance,state,id);
CREATE UNIQUE INDEX IF NOT EXISTS single_run ON jobs(account,instance) WHERE state IN ('DISPATCHING','RUNNING','UNKNOWN');
CREATE TABLE IF NOT EXISTS power(account TEXT, instance TEXT, phase TEXT NOT NULL, since INTEGER NOT NULL, idle INTEGER NOT NULL DEFAULT 0,cards INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(account,instance));
CREATE TABLE IF NOT EXISTS bills(account TEXT, instance TEXT, start INTEGER, finish INTEGER, cards INTEGER);
PRAGMA user_version=4;
CREATE TABLE IF NOT EXISTS bindings(serial TEXT PRIMARY KEY, digest TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS remove_binding AFTER DELETE ON public_keys
BEGIN DELETE FROM bindings WHERE serial=OLD.serial; END;
CREATE TABLE IF NOT EXISTS job_specs(id INTEGER PRIMARY KEY,interactive INTEGER NOT NULL DEFAULT 0,attached INTEGER NOT NULL DEFAULT 0,manifest TEXT NOT NULL DEFAULT '{}',stage TEXT NOT NULL DEFAULT '',template TEXT NOT NULL DEFAULT '',outputs TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS plans(account TEXT,instance TEXT,owner TEXT,name TEXT,definition TEXT NOT NULL,PRIMARY KEY(account,instance,owner,name));
CREATE TABLE IF NOT EXISTS extensions(account TEXT,instance TEXT,username TEXT,until_at INTEGER,PRIMARY KEY(account,instance));
PRAGMA user_version=5;
