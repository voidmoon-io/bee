//! A watcher accepts a push and freezes its destinations in a single commit.
//! One leased dispatcher advances each delivery one destination at a time.
use super::{Error, Journal};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Push {
    pub source: String,
    pub event_name: String,
    pub payload: Value,
    pub pinned_unix: Option<i64>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub definition: String,
}
#[derive(Debug, Clone)]
pub struct Delivery {
    pub id: i64,
    pub event: Push,
    pub targets: Vec<Target>,
    pub position: usize,
    pub claimed: bool,
    nonce: String,
}
impl Delivery {
    pub fn token(&self) -> String {
        format!("{}:{}", self.nonce, self.position)
    }
}
pub struct ReplayKeys {
    pub keys: Vec<Vec<u8>>,
    pub window_ms: i64,
    pub max_keys: usize,
}
pub struct Ingress {
    pub now_ms: i64,
    pub replay: Option<ReplayKeys>,
    pub rate_window_ms: i64,
    pub rate_limit: u32,
    pub valid: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Accepted(i64),
    Duplicate,
    Full,
    Limited,
    Malformed,
}

fn index_targets(
    db: &rusqlite::Connection,
    id: i64,
    pos: usize,
    targets: &[Target],
) -> Result<(), Error> {
    if pos >= targets.len().max(1) {
        return Err(Error::Invalid);
    }
    let mut insert =
        db.prepare("INSERT INTO orch_destinations(push,slot,name,definition) VALUES(?1,?2,?3,?4)")?;
    for (slot, t) in targets.iter().enumerate().skip(pos) {
        insert.execute(params![id, slot as i64, t.name, t.definition])?;
    }
    Ok(())
}

impl Journal {
    pub fn install_deliveries(&self, existing: bool) -> Result<(), Error> {
        if !existing {
            self.db.execute_batch(
                "CREATE TABLE IF NOT EXISTS orch_push(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nonce TEXT NOT NULL, event BLOB NOT NULL, targets BLOB NOT NULL,
                position INTEGER NOT NULL DEFAULT 0, claimed INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS orch_push_keys(
                    source TEXT NOT NULL, key BLOB NOT NULL, expires INTEGER NOT NULL,
                    PRIMARY KEY(source,key));
                CREATE INDEX IF NOT EXISTS orch_push_expiry ON orch_push_keys(expires);
                CREATE TABLE IF NOT EXISTS orch_push_rates(source TEXT NOT NULL, expires INTEGER NOT NULL);
                CREATE INDEX IF NOT EXISTS orch_push_rate_source ON orch_push_rates(source,expires);
                CREATE INDEX IF NOT EXISTS orch_push_rate_expiry ON orch_push_rates(expires);",
            )?;
        }
        self.db
            .prepare("SELECT event,targets,position,claimed,nonce FROM orch_push")?;
        self.db
            .prepare("SELECT source,key,expires FROM orch_push_keys")?;
        self.db
            .prepare("SELECT source,expires FROM orch_push_rates")?;
        let tx = self.db.unchecked_transaction()?;
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='orch_destinations' AND type='table')",[],|r|r.get::<_,bool>(0))? {
            tx.execute_batch("CREATE TABLE orch_destinations(
                push INTEGER NOT NULL REFERENCES orch_push(id) ON DELETE CASCADE,
                slot INTEGER NOT NULL, name TEXT NOT NULL, definition TEXT NOT NULL,
                PRIMARY KEY(push,slot));
                CREATE INDEX orch_destination_order ON orch_destinations(name,push);
                CREATE TRIGGER orch_advance_destination AFTER UPDATE OF position ON orch_push
                BEGIN DELETE FROM orch_destinations WHERE push=NEW.id AND slot<NEW.position; END;")?;
            let mut stmt=tx.prepare("SELECT id,position,targets FROM orch_push")?;
            let mut rows=stmt.query([])?;
            while let Some(row)=rows.next()? {
                index_targets(&tx,row.get(0)?,row.get::<_,u32>(1)? as usize,&serde_json::from_slice::<Vec<Target>>(&row.get::<_,Vec<u8>>(2)?)?)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Permanent validation failures consume replay keys. Backpressure and failed
    /// writes roll the reservation back so the sender can retry unchanged.
    pub fn admit_push(
        &mut self,
        event: &Push,
        targets: &[Target],
        ingress: Option<&Ingress>,
        capacity: usize,
    ) -> Result<Admission, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(ingress) = ingress {
            if let Some(keys) = &ingress.replay {
                tx.execute(
                    "DELETE FROM orch_push_keys WHERE expires<=?1",
                    [ingress.now_ms],
                )?;
                for key in &keys.keys {
                    if tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM orch_push_keys WHERE source=?1 AND key=?2)",
                        params![event.source, key],
                        |r| r.get::<_, bool>(0),
                    )? {
                        return Ok(Admission::Duplicate);
                    }
                }
                let used: u32 = tx.query_row(
                    "SELECT count(*) FROM orch_push_keys WHERE source=?1",
                    [&event.source],
                    |r| r.get(0),
                )?;
                if keys.keys.len() > keys.max_keys.saturating_sub(used as usize) {
                    return Ok(Admission::Full);
                }
                for key in &keys.keys {
                    tx.execute(
                        "INSERT INTO orch_push_keys VALUES(?1,?2,?3)",
                        params![
                            event.source,
                            key,
                            ingress.now_ms.saturating_add(keys.window_ms)
                        ],
                    )?;
                }
            }
            if !ingress.valid {
                tx.commit()?;
                return Ok(Admission::Malformed);
            }
        }
        if tx.query_row("SELECT count(*) FROM orch_push", [], |r| r.get::<_, u32>(0))? as usize
            >= capacity
        {
            return Ok(Admission::Full);
        }
        if let Some(ingress) = ingress {
            tx.execute(
                "DELETE FROM orch_push_rates WHERE expires<=?1",
                [ingress.now_ms],
            )?;
            let used: u32 = tx.query_row(
                "SELECT count(*) FROM orch_push_rates WHERE source=?1",
                [&event.source],
                |r| r.get(0),
            )?;
            if used >= ingress.rate_limit {
                return Ok(Admission::Limited);
            }
            tx.execute(
                "INSERT INTO orch_push_rates(source,expires) VALUES(?1,?2)",
                params![
                    event.source,
                    ingress.now_ms.saturating_add(ingress.rate_window_ms)
                ],
            )?;
        }
        tx.execute(
            "INSERT INTO orch_push(nonce,event,targets) VALUES(hex(randomblob(16)),?1,?2)",
            params![serde_json::to_vec(event)?, serde_json::to_vec(targets)?],
        )?;
        let id = tx.last_insert_rowid();
        index_targets(&tx, id, 0, targets)?;
        tx.commit()?;
        Ok(Admission::Accepted(id))
    }

    pub fn pending_pushes(&self) -> Result<Vec<Push>, Error> {
        let mut stmt = self.db.prepare("SELECT event FROM orch_push ORDER BY id")?;
        let mut rows = stmt.query([])?;
        let mut result = vec![];
        while let Some(row) = rows.next()? {
            result.push(serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?)?);
        }
        Ok(result)
    }
    /// Inspect only route metadata. Keep future destinations behind the
    /// earlier event even while its first subscriber is still running.
    pub fn ready_targets(&self) -> Result<Vec<(i64, Option<Target>)>, Error> {
        let mut stmt = self.db.prepare(
            "SELECT p.id,d.name,d.definition FROM orch_push p
            LEFT JOIN orch_destinations d ON d.push=p.id AND d.slot=p.position
            WHERE NOT EXISTS(SELECT 1 FROM orch_destinations older
                             WHERE older.name=d.name AND older.push<p.id)
            ORDER BY p.id",
        )?;
        let rows = stmt.query_map([], |row| {
            let target = match row.get::<_, Option<String>>(1)? {
                Some(name) => Some(Target {
                    name,
                    definition: row.get(2)?,
                }),
                None => None,
            };
            Ok((row.get(0)?, target))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
    pub fn has_push(&self) -> Result<bool, Error> {
        Ok(self
            .db
            .query_row("SELECT EXISTS(SELECT 1 FROM orch_push)", [], |r| r.get(0))?)
    }
    pub fn next_push(&self, id: Option<i64>) -> Result<Option<Delivery>, Error> {
        let row = self
            .db
            .query_row(
                "SELECT id,nonce,event,targets,position,claimed FROM orch_push
             WHERE (?1 IS NULL OR id=?1) ORDER BY id LIMIT 1",
                [id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, u32>(4)? as usize,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, nonce, event, targets, position, claimed)) = row else {
            return Ok(None);
        };
        let targets: Vec<Target> = serde_json::from_slice(&targets)?;
        if position >= targets.len().max(1) {
            return Err(Error::Invalid);
        }
        Ok(Some(Delivery {
            id,
            nonce,
            event: serde_json::from_slice(&event)?,
            targets,
            position,
            claimed,
        }))
    }
    pub fn claim_target(&self, d: &Delivery) -> Result<(), Error> {
        if self.db.execute(
            "UPDATE orch_push SET claimed=1 WHERE id=?1 AND nonce=?2 AND position=?3 AND claimed=0",
            params![d.id, d.nonce, d.position as i64],
        )? != 1
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub fn finish_target(&self, d: &Delivery) -> Result<(), Error> {
        let sql = if d.position + 1 >= d.targets.len() {
            "DELETE FROM orch_push WHERE id=?1 AND nonce=?2 AND position=?3 AND claimed=1"
        } else {
            "UPDATE orch_push SET position=position+1,claimed=0 WHERE id=?1 AND nonce=?2 AND position=?3 AND claimed=1"
        };
        if self
            .db
            .execute(sql, params![d.id, d.nonce, d.position as i64])?
            != 1
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
