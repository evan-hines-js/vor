//! Wiping an opened database, with the `zeroize` feature.
//!
//! Protected values wipe themselves when dropped, but everything else a database holds (unprotected
//! fields such as user names, URLs and notes, every version in each entry's history, attachments,
//! custom data, auto-type sequences, group names and notes, and the database's own metadata) is
//! ordinary memory. [Database::zeroize][zeroize::Zeroize::zeroize] wipes all of it, so an
//! application that has read what it needs can leave nothing readable behind. Maps holding text
//! are emptied, their keys and values wiped; the database keeps its structure of entries and
//! groups, with nothing in them.

use std::collections::HashMap;

use zeroize::Zeroize;

use crate::db::{
    Attachment, AutoType, AutoTypeAssociation, CustomDataItem, CustomDataValue, CustomIcon, Database, Entry,
    Group, History, Meta, Value,
};

/// Empty `map`, wiping each key and value.
fn wipe_map<V: Zeroize>(map: &mut HashMap<String, V>) {
    for (mut key, mut value) in map.drain() {
        key.zeroize();
        value.zeroize();
    }
}

impl<T: Zeroize> Zeroize for Value<T> {
    fn zeroize(&mut self) {
        match self {
            Value::Unprotected(data) => data.zeroize(),
            Value::Protected(data) => data.zeroize(),
        }
    }
}

impl Zeroize for CustomDataValue {
    fn zeroize(&mut self) {
        match self {
            CustomDataValue::String(text) => text.zeroize(),
            CustomDataValue::Binary(data) => data.zeroize(),
        }
    }
}

impl Zeroize for CustomDataItem {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl Zeroize for AutoTypeAssociation {
    fn zeroize(&mut self) {
        self.window.zeroize();
        self.sequence.zeroize();
    }
}

impl Zeroize for AutoType {
    fn zeroize(&mut self) {
        self.default_sequence.zeroize();
        self.associations.zeroize();
    }
}

impl Zeroize for History {
    fn zeroize(&mut self) {
        self.entries.zeroize();
    }
}

impl Zeroize for Entry {
    fn zeroize(&mut self) {
        wipe_map(&mut self.fields);
        self.autotype.zeroize();
        self.tags.zeroize();
        wipe_map(&mut self.custom_data);
        self.override_url.zeroize();
        for (mut name, _) in self.attachments.drain() {
            name.zeroize();
        }
        if let Some(history) = &mut self.history {
            history.zeroize();
        }
    }
}

impl Zeroize for Group {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.notes.zeroize();
        self.tags.zeroize();
        wipe_map(&mut self.custom_data);
        self.default_autotype_sequence.zeroize();
    }
}

impl Zeroize for Attachment {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl Zeroize for CustomIcon {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.data.zeroize();
    }
}

impl Zeroize for Meta {
    fn zeroize(&mut self) {
        self.generator.zeroize();
        self.database_name.zeroize();
        self.database_description.zeroize();
        self.default_username.zeroize();
        wipe_map(&mut self.custom_data);
    }
}

impl Zeroize for Database {
    fn zeroize(&mut self) {
        self.entries.values_mut().for_each(Zeroize::zeroize);
        self.groups.values_mut().for_each(Zeroize::zeroize);
        self.attachments.values_mut().for_each(Zeroize::zeroize);
        self.custom_icons.values_mut().for_each(Zeroize::zeroize);
        self.meta.zeroize();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use zeroize::Zeroize;

    use crate::db::{fields, Database, Value};

    #[test]
    fn zeroize_leaves_no_text_in_entries_history_or_attachments() {
        let mut db = Database::new();
        db.meta.database_name = Some("private".into());
        db.root_mut().edit(|g| g.notes = Some("group notes".into()));
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::USERNAME, "ada");
            e.set_protected(fields::PASSWORD, "hunter2");
            e.add_attachment("note.txt", Value::unprotected(b"attached".to_vec()));
            let mut older = crate::db::Entry::new(e.parent);
            older.set_unprotected(fields::USERNAME, "ada-before");
            e.history.get_or_insert_with(Default::default).add_entry(older);
        });

        db.zeroize();

        let entry = db.iter_all_entries().next().unwrap();
        assert!(entry.fields.is_empty());
        assert!(entry.attachments().next().is_none());
        assert!(entry
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .all(|e| e.fields.is_empty()));
        assert!(db.iter_all_attachments().all(|a| a.get().is_empty()));
        assert_eq!(db.root().notes, None);
        assert_eq!(db.meta.database_name, None);
    }
}
