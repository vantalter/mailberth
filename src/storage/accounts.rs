use super::{Store, next_validity};
use crate::{
    Error, Result,
    config::{address, domain},
};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier},
};
use rusqlite::{OptionalExtension, TransactionBehavior};

fn password_hash(password: &str) -> Result<String> {
    if !(1..=1024).contains(&password.len()) || password.contains(['\0', '\n', '\r']) {
        return Err(Error::Invalid(
            "expected a single password of 1 to 1024 bytes",
        ));
    }
    Ok(Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|_| Error::Auth)?
        .to_string())
}
fn host(address: &str) -> Result<&str> {
    address
        .split_once('@')
        .map(|(_, h)| h)
        .ok_or(Error::Invalid("address"))
}

impl Store {
    pub fn add_domain(&mut self, name: &str, relay: &str) -> Result<()> {
        if !self.config.relay.contains_key(relay) {
            return Err(Error::Invalid("unknown relay"));
        }
        self.db.execute(
            "INSERT INTO domains(name,relay_id,quota_default_bytes,created_at)
            VALUES(?,?,?,CAST(unixepoch('subsec')*1000 AS INTEGER))",
            (
                domain(name)?,
                relay,
                self.config.storage.mailbox_quota_bytes,
            ),
        )?;
        Ok(())
    }

    pub fn add_user(&mut self, login: &str, password: &str) -> Result<()> {
        let login = address(login)?;
        let hash = password_hash(password)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (account,domain_id):(i64,i64)=tx.query_row(
            "INSERT INTO accounts(domain_id,login,password_phc,quota_bytes,created_at,updated_at)
            SELECT id,?,?,quota_default_bytes,cast(unixepoch('subsec')*1000 AS INTEGER),cast(unixepoch('subsec')*1000 AS INTEGER)
            FROM domains WHERE name=? AND enabled=1 RETURNING id,domain_id",
            (&login,hash,host(&login)?),|r|Ok((r.get(0)?,r.get(1)?)))?;
        tx.execute("INSERT INTO identities(domain_id,account_id,address,receive_enabled,send_enabled,is_primary)
            VALUES(?,?,?,1,1,1)",(domain_id,account,&login))?;
        tx.execute("INSERT INTO account_usage(account_id) VALUES(?)", [account])?;
        for name in ["INBOX", "Sent", "Drafts", "Trash", "Junk", "Archive"] {
            let special = (name != "INBOX").then(|| format!("\\{name}"));
            tx.execute(
                "INSERT INTO mailboxes(account_id,name,name_key,special_use,uidvalidity)
                VALUES(?1,?2,?2,?3,?4)",
                (account, name, special, next_validity(&tx)?),
            )?;
        }
        tx.execute(
            "INSERT INTO subscriptions SELECT account_id,name FROM mailboxes WHERE account_id=?",
            [account],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn add_alias(&mut self, alias: &str, login: &str, allow_send: bool) -> Result<()> {
        let alias = address(alias)?;
        let count=self.db.execute("INSERT INTO identities(domain_id,account_id,address,receive_enabled,send_enabled,is_primary)
            SELECT d.id,a.id,?,?,?,0 FROM domains d,accounts a
            WHERE d.name=? AND a.login=? AND d.enabled=1 AND a.enabled=1",
            (&alias,true,allow_send,host(&alias)?,address(login)?))?;
        if count == 0 {
            return Err(Error::Missing);
        }
        Ok(())
    }

    pub fn change_password(&mut self, login: &str, password: &str) -> Result<()> {
        self.update_user(login, Some(password_hash(password)?))
    }
    pub fn disable(&mut self, login: &str) -> Result<()> {
        self.update_user(login, None)
    }
    fn update_user(&mut self, login: &str, hash: Option<String>) -> Result<()> {
        let count = self.db.execute(
            "UPDATE accounts SET password_phc=coalesce(?1,password_phc),
            enabled=CASE WHEN ?1 IS NULL THEN 0 ELSE enabled END,auth_generation=auth_generation+1,
            updated_at=CAST(unixepoch('subsec')*1000 AS INTEGER) WHERE login=?2",
            (hash, address(login)?),
        )?;
        if count == 0 {
            return Err(Error::Missing);
        }
        Ok(())
    }

    /// Local credential check only. The generation must still match at mutation time.
    pub fn authenticate(&self, login: &str, password: &str) -> Result<Option<(i64, i64)>> {
        if password.len() > 1024 {
            return Ok(None);
        }
        let row:Option<(i64,i64,String)>=self.db.query_row(
            "SELECT a.id,a.auth_generation,a.password_phc FROM accounts a JOIN domains d ON d.id=a.domain_id
             WHERE a.login=? AND a.enabled=1 AND d.enabled=1",[address(login).unwrap_or_default()],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let Some((id, generation, hash)) = row else {
            password_hash("dummy verification")?;
            return Ok(None);
        };
        // Only accept our own bounded work factors.
        if !hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$") {
            return Err(Error::Integrity);
        }
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), hash.as_str())
            .is_ok()
            .then_some((id, generation)))
    }

    pub(crate) fn session_valid(&self, session: (i64, i64)) -> Result<bool> {
        Ok(self.db.prepare("SELECT 1 FROM accounts a JOIN domains d ON d.id=a.domain_id WHERE a.id=? AND a.auth_generation=? AND a.enabled=1 AND d.enabled=1")?.exists(session)?)
    }
    pub fn can_send(&self, session: (i64, i64), sender: &str) -> Result<bool> {
        Ok(self
            .db
            .prepare(
                "SELECT 1 FROM identities i JOIN accounts a ON i.account_id=a.id
            JOIN domains d ON d.id=i.domain_id JOIN domains home ON home.id=a.domain_id
            WHERE a.id=? AND a.auth_generation=? AND i.address=? AND i.send_enabled=1
            AND a.enabled=1 AND d.enabled=1 AND home.enabled=1",
            )?
            .exists((session.0, session.1, address(sender)?))?)
    }

    pub(crate) fn list(&self, users: bool) -> Result<String> {
        let sql = if users {
            "SELECT login,enabled FROM accounts ORDER BY login LIMIT 1001"
        } else {
            "SELECT name,enabled FROM domains ORDER BY name LIMIT 1001"
        };
        let mut stmt = self.db.prepare(sql)?;
        let mut output = String::new();
        for (n, row) in stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))?
            .enumerate()
        {
            let (name, active) = row?;
            if n >= 1000 {
                return Err(Error::Invalid("listing exceeds preview limit"));
            }
            output.push_str(&name);
            output.push_str(if active {
                "\tenabled\n"
            } else {
                "\tdisabled\n"
            });
        }
        Ok(output)
    }
}
