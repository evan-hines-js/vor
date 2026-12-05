//! The tables an extension keeps in this store, reached only through the
//! extension's own connection ([`crate::extension::ExtensionStore`]). Every
//! statement on it, its schema included, runs under an authorizer installed
//! once, for the connection's whole life, that admits only the tables,
//! indexes and triggers of the extension's namespace in the main database,
//! and the connection's own transactions on them. The schema's foreign keys
//! name only tables of the namespace.
use crate::{extension::ExtensionNamespace, store::StoreError};
use rusqlite::{
    hooks::{AuthAction, AuthContext, Authorization},
    Connection,
};

/// The SQL functions an extension statement may call: SQLite's built-in
/// pure scalar and aggregate functions.
const PURE_FUNCTIONS: [&str; 41] = [
    "abs",
    "avg",
    "char",
    "coalesce",
    "concat",
    "concat_ws",
    "count",
    "format",
    "glob",
    "group_concat",
    "hex",
    "ifnull",
    "iif",
    "instr",
    "length",
    "like",
    "likelihood",
    "likely",
    "lower",
    "ltrim",
    "max",
    "min",
    "nullif",
    "octet_length",
    "printf",
    "quote",
    "replace",
    "round",
    "rtrim",
    "sign",
    "string_agg",
    "substr",
    "substring",
    "sum",
    "total",
    "trim",
    "typeof",
    "unhex",
    "unicode",
    "unlikely",
    "upper",
];

const SCHEMA_TABLE: &str = "sqlite_master";

/// What an extension's own connection may do in this store.
struct Confinement {
    prefix: String,
}

impl Confinement {
    fn new(namespace: ExtensionNamespace) -> Self {
        Self {
            prefix: namespace.table_prefix(),
        }
    }

    fn decide(&self, context: AuthContext<'_>) -> Authorization {
        if self.permits(context) {
            Authorization::Allow
        } else {
            Authorization::Deny
        }
    }

    fn permits(&self, context: AuthContext<'_>) -> bool {
        let main = context.database_name == Some("main");
        let owned = |name: &str| main && self.owns(name);
        match context.action {
            AuthAction::Select | AuthAction::Recursive | AuthAction::Transaction { .. } => true,
            // The schema row a permitted CREATE adds, finds by its rowid and
            // completes. SQLite refuses any direct write to the schema table
            // while `writable_schema` is off, and no extension statement can
            // turn it on.
            AuthAction::Insert {
                table_name: SCHEMA_TABLE,
            }
            | AuthAction::Update {
                table_name: SCHEMA_TABLE,
                ..
            }
            | AuthAction::Read {
                table_name: SCHEMA_TABLE,
                column_name: "ROWID",
            } => main,
            AuthAction::Function { function_name } => PURE_FUNCTIONS
                .iter()
                .any(|pure| pure.eq_ignore_ascii_case(function_name)),
            // A count of every row names its table with no database.
            AuthAction::Read {
                table_name,
                column_name: "",
            } if context.database_name.is_none() => self.owns(table_name),
            // A permitted CREATE INDEX fills the new index.
            AuthAction::Reindex { index_name: name }
            | AuthAction::Read {
                table_name: name, ..
            }
            | AuthAction::Insert { table_name: name }
            | AuthAction::Update {
                table_name: name, ..
            }
            | AuthAction::Delete { table_name: name }
            | AuthAction::CreateTable { table_name: name } => owned(name),
            AuthAction::CreateIndex {
                index_name,
                table_name,
            } => owned(table_name) && (owned(index_name) || autoindex_of(index_name, table_name)),
            AuthAction::CreateTrigger {
                trigger_name,
                table_name,
            } => owned(table_name) && owned(trigger_name),
            _ => false,
        }
    }

    fn owns(&self, name: &str) -> bool {
        name.len() > self.prefix.len()
            && name
                .get(..self.prefix.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&self.prefix))
    }
}

/// Whether `index` is the name SQLite gives the index of a `UNIQUE` or
/// `PRIMARY KEY` constraint on `table`, a name no statement may choose.
fn autoindex_of(index: &str, table: &str) -> bool {
    index
        .strip_prefix("sqlite_autoindex_")
        .and_then(|rest| rest.strip_prefix(table))
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// Who an extension connection's statement is from, as its authorizer
/// decides it: the vault opening it, the extension's schema, or the
/// extension.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Stage {
    /// The vault's own statements as the connection opens: the schema's
    /// transaction and the check of its foreign keys.
    Vault = 0,
    /// The extension's schema, inside the vault's transaction, which it
    /// cannot end.
    Schema = 1,
    /// Every statement after the connection opened, for its whole life.
    Extension = 2,
}

/// The stage an extension connection is in, shared with its authorizer.
struct Current(std::sync::atomic::AtomicU8);

impl Current {
    fn enter(&self, stage: Stage) {
        self.0
            .store(stage as u8, std::sync::atomic::Ordering::SeqCst);
    }

    fn stage(&self) -> Stage {
        match self.0.load(std::sync::atomic::Ordering::SeqCst) {
            0 => Stage::Vault,
            1 => Stage::Schema,
            _ => Stage::Extension,
        }
    }
}

/// Confine every statement `conn` runs from now on to the tables, indexes
/// and triggers of `namespace`, and its own transactions on them, after
/// running `schema` under the same confinement: the one confinement of an
/// extension's own connection, never removed. The schema runs in one
/// transaction, kept only when every foreign key of the namespace's tables
/// names a table of the namespace.
pub(crate) fn confine_for_life(
    conn: &mut Connection,
    namespace: ExtensionNamespace,
    schema: &str,
) -> Result<(), StoreError> {
    let confinement = Confinement::new(namespace);
    let current = std::sync::Arc::new(Current(std::sync::atomic::AtomicU8::new(
        Stage::Vault as u8,
    )));
    let deciding = current.clone();
    conn.authorizer(Some(move |context: AuthContext<'_>| {
        match deciding.stage() {
            Stage::Vault => Authorization::Allow,
            Stage::Schema if matches!(context.action, AuthAction::Transaction { .. }) => {
                Authorization::Deny
            }
            Stage::Schema | Stage::Extension => confinement.decide(context),
        }
    }))?;
    let tx = conn.transaction()?;
    current.enter(Stage::Schema);
    let ran = tx.execute_batch(schema);
    current.enter(Stage::Vault);
    ran?;
    refuse_foreign_references(&tx, &Confinement::new(namespace))?;
    tx.commit()?;
    current.enter(Stage::Extension);
    Ok(())
}

/// Refuse a foreign key of a table of the confinement's namespace that
/// names a table outside it.
fn refuse_foreign_references(
    conn: &Connection,
    confinement: &Confinement,
) -> Result<(), StoreError> {
    let mut statement = conn.prepare(
        "SELECT m.name, f.\"table\" FROM sqlite_schema AS m, pragma_foreign_key_list(m.name) AS f
         WHERE m.type = 'table'",
    )?;
    let references = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for reference in references {
        let (table, parent) = reference?;
        if confinement.owns(&table) && !confinement.owns(&parent) {
            return Err(StoreError::ForeignReference);
        }
    }
    Ok(())
}

/// Install the authorizer before the engine starts its entry transaction.
/// It confines only statements made through the extension handle.
pub(crate) fn prepare_entry(
    conn: &mut Connection,
    namespace: ExtensionNamespace,
) -> rusqlite::Result<std::sync::Arc<std::sync::atomic::AtomicBool>> {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let enabled = Arc::new(AtomicBool::new(false));
    let active = enabled.clone();
    let confinement = Confinement::new(namespace);
    conn.authorizer(Some(move |context: AuthContext<'_>| {
        if !active.load(Ordering::SeqCst) {
            return Authorization::Allow;
        }
        if matches!(
            context.action,
            AuthAction::Select
                | AuthAction::Recursive
                | AuthAction::Read { .. }
                | AuthAction::Insert { .. }
                | AuthAction::Update { .. }
                | AuthAction::Delete { .. }
                | AuthAction::Function { .. }
        ) {
            confinement.decide(context)
        } else {
            Authorization::Deny
        }
    }))?;
    Ok(enabled)
}

#[cfg(test)]
mod tests {
    use super::super::EntryStore;
    use vor_test_fixtures::{group, test_master_key};

    #[test]
    fn no_vault_table_or_index_carries_the_extension_prefix() {
        let directory = vor_test_fixtures::vault_directory();
        let store = EntryStore::create(
            &directory.path().join(crate::layout::shared_database(
                crate::home::SharedSlot::FIRST,
            )),
            group(1),
            test_master_key(),
        )
        .unwrap();
        let names = store
            .conn
            .prepare("SELECT name FROM sqlite_master")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(names.iter().any(|name| name == "entries"));
        assert!(
            names.iter().all(|name| !name
                .to_ascii_lowercase()
                .starts_with(crate::extension::EXTENSION_PREFIX)),
            "{names:?}"
        );
    }
}
