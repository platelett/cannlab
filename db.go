package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"time"
)

// The gateway and local administrator run in separate processes. Serialize
// the small inventory transaction, never an upstream call, on the volume.
const schema = `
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
PRAGMA user_version=3;`

type stateTx struct{ *sql.Tx }

func (s store) transaction(fn func(*sql.Tx) error) error {
	dir, e := os.Open(s.dir)
	if e != nil {
		return e
	}
	defer dir.Close()
	if e = unix.Flock(int(dir.Fd()), unix.LOCK_EX); e != nil {
		return e
	}
	path := filepath.Join(s.dir, "gateway.db")
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	f.Close()
	db, e := sql.Open("sqlite", path)
	if e != nil {
		return e
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var version int
	if e = db.QueryRow("PRAGMA user_version").Scan(&version); e != nil {
		return e
	}
	if version == 0 {
		if _, e = db.Exec(schema); e != nil {
			return e
		}
	} else if version != 3 {
		return errors.New("不支持的数据库版本")
	}
	if _, e = db.Exec("PRAGMA secure_delete=ON"); e != nil {
		return e
	}
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = fn(tx); e != nil {
		return e
	}
	return tx.Commit()
}
func scanRows(tx *sql.Tx, q string, fn func(*sql.Rows) error) error {
	r, e := tx.Query(q)
	if e != nil {
		return e
	}
	defer r.Close()
	for r.Next() {
		if e = fn(r); e != nil {
			return e
		}
	}
	return r.Err()
}
func (s store) locked(fn func(*book) error) error {
	return s.transaction(func(tx *sql.Tx) error {
		b := book{tx: stateTx{tx}, Keys: map[string]grant{}, Ports: map[int]binding{}, People: map[subject]person{}, Sync: map[target]syncState{}}
		e := tx.QueryRow("SELECT active FROM settings WHERE id=1").Scan(&b.Active)
		if e == nil {
			b.Accounts = map[string]account{}
		} else if !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		tables := []struct {
			name string
			read func(*sql.Rows) error
		}{
			{"accounts", func(r *sql.Rows) error {
				var id string
				var a account
				if e := r.Scan(&id, &a.Login, &a.Saved, &a.Temp, &a.Host); e != nil {
					return e
				}
				if b.Accounts == nil {
					return errors.New("missing settings")
				}
				b.Accounts[id] = a
				return nil
			}},
			{"ports", func(r *sql.Rows) error {
				var port int
				var v binding
				if e := r.Scan(&port, &v.Account, &v.ID, &v.User, &v.Name); e != nil {
					return e
				}
				b.Ports[port] = v
				return nil
			}},
			{"grants", func(r *sql.Rows) error {
				var name string
				var g grant
				var exp int64
				var raw [4]string
				if e := r.Scan(&name, &g.Digest, &exp, &raw[0], &raw[1], &raw[2], &raw[3]); e != nil {
					return e
				}
				for i, dst := range []*[]string{&g.IDs, &g.Instances, &g.Scopes, &g.Users} {
					if e := json.Unmarshal([]byte(raw[i]), dst); e != nil {
						return e
					}
				}
				g.Expires = time.Unix(exp, 0).UTC()
				b.Keys[name] = g
				return nil
			}},
			{"users", func(r *sql.Rows) error {
				var k subject
				var p person
				if e := r.Scan(&k.Account, &k.ID, &k.Name, &p.UID, &p.GID, &p.Enabled); e != nil {
					return e
				}
				p.Name = k.Name
				b.People[k] = p
				return nil
			}},
			{"public_keys", func(r *sql.Rows) error {
				var k subject
				var x userKey
				if e := r.Scan(&k.Account, &k.ID, &k.Name, &x.Label, &x.Fingerprint, &x.Serial); e != nil {
					return e
				}
				p, ok := b.People[k]
				if !ok {
					return errors.New("orphan key")
				}
				p.Keys = append(p.Keys, x)
				b.People[k] = p
				return nil
			}},
			{"instances", func(r *sql.Rows) error {
				var k target
				var st syncState
				if e := r.Scan(&k.Account, &k.ID, &st.Revision, &st.State, &st.Checked, &st.Detail); e != nil {
					return e
				}
				b.Sync[k] = st
				return nil
			}},
		}
		for _, t := range tables {
			if e = scanRows(tx, "SELECT * FROM "+t.name, t.read); e != nil {
				return e
			}
		}
		return fn(&b)
	})
}
func encoded(v []string) string { data, _ := json.Marshal(v); return string(data) }
func (s store) save(b *book) error {
	tx := b.tx.Tx
	if tx == nil {
		return errors.New("missing transaction")
	}
	if _, e := tx.Exec("DELETE FROM public_keys;DELETE FROM users;DELETE FROM grants;DELETE FROM ports;DELETE FROM accounts;DELETE FROM instances;"); e != nil {
		return e
	}
	if _, e := tx.Exec("INSERT OR REPLACE INTO settings VALUES(1,?)", b.Active); e != nil {
		return e
	}
	for id, a := range b.Accounts {
		if _, e := tx.Exec("INSERT INTO accounts VALUES(?,?,?,?,?)", id, a.Login, a.Saved, a.Temp, a.Host); e != nil {
			return e
		}
	}
	for n, v := range b.Ports {
		if _, e := tx.Exec("INSERT INTO ports VALUES(?,?,?,?,?)", n, v.Account, v.ID, v.User, v.Name); e != nil {
			return e
		}
	}
	for n, g := range b.Keys {
		if _, e := tx.Exec("INSERT INTO grants VALUES(?,?,?,?,?,?,?)", n, g.Digest, g.Expires.Unix(), encoded(g.IDs), encoded(g.Instances), encoded(g.Scopes), encoded(g.Users)); e != nil {
			return e
		}
	}
	for k, p := range b.People {
		if _, e := tx.Exec("INSERT INTO users VALUES(?,?,?,?,?,?)", k.Account, k.ID, k.Name, p.UID, p.GID, p.Enabled); e != nil {
			return e
		}
		for _, x := range p.Keys {
			if _, e := tx.Exec("INSERT INTO public_keys VALUES(?,?,?,?,?,?)", k.Account, k.ID, k.Name, x.Label, x.Fingerprint, x.Serial); e != nil {
				return e
			}
		}
	}
	for k, v := range b.Sync {
		if _, e := tx.Exec("INSERT INTO instances VALUES(?,?,?,?,?,?)", k.Account, k.ID, v.Revision, v.State, v.Checked, v.Detail); e != nil {
			return e
		}
	}
	return nil
}
func audit(tx *sql.Tx, actor, action string, t target, user, result string) error {
	_, e := tx.Exec("INSERT INTO audit(at,actor,action,account,instance,username,result) VALUES(?,?,?,?,?,?,?)", time.Now().Unix(), actor, action, t.Account, t.ID, user, result)
	return e
}
func (s store) record(actor, action string, t target, user, result string) {
	_ = s.transaction(func(tx *sql.Tx) error { return audit(tx, actor, action, t, user, result) })
}
func (s store) history(out io.Writer) error {
	return s.transaction(func(tx *sql.Tx) error {
		return scanRows(tx, "SELECT at,actor,action,account,instance,username,result FROM audit ORDER BY id DESC LIMIT 100", func(r *sql.Rows) error {
			var at int64
			var a, b, c, d, f, g string
			if e := r.Scan(&at, &a, &b, &c, &d, &f, &g); e != nil {
				return e
			}
			_, e := fmt.Fprintln(out, time.Unix(at, 0).UTC().Format(time.RFC3339), a, b, c, d, f, g)
			return e
		})
	})
}
