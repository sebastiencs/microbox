use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const DEFAULT_COLLECTION_ID: &str = "default";
const DEFAULT_COLLECTION_LABEL: &str = "Default";
const STORE_FILENAME: &str = "store.json";

/// A stored secret item inside a Secret Service collection.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredItem {
    pub id: String,
    pub label: String,
    pub attributes: BTreeMap<String, String>,
    pub secret: Vec<u8>,
    pub content_type: String,
    pub created: u64,
    pub modified: u64,
}

impl fmt::Debug for StoredItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredItem")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("attributes", &self.attributes)
            .field("secret", &"[REDACTED]")
            .field("content_type", &self.content_type)
            .field("created", &self.created)
            .field("modified", &self.modified)
            .finish()
    }
}

/// A stored Secret Service collection containing items.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredCollection {
    pub id: String,
    pub label: String,
    pub created: u64,
    pub modified: u64,
    pub items: BTreeMap<String, StoredItem>,
}

#[derive(Serialize)]
struct PersistedStoreRef<'a> {
    next_id: u64,
    collections: &'a BTreeMap<String, StoredCollection>,
    aliases: &'a BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct PersistedStore {
    next_id: u64,
    collections: BTreeMap<String, StoredCollection>,
    aliases: BTreeMap<String, String>,
}

/// Persistent, profile-scoped Secret Service store backed by a `0o600` JSON file.
#[derive(Debug, Clone)]
pub struct SecretStore {
    path: PathBuf,
    next_id: u64,
    collections: BTreeMap<String, StoredCollection>,
    aliases: BTreeMap<String, String>,
}

impl SecretStore {
    /// Loads `<dir>/store.json` or initializes a fresh store with a `"default"` collection and alias.
    pub fn load_or_init(dir: &Path) -> io::Result<SecretStore> {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;

        let path = dir.join(STORE_FILENAME);
        let mut needs_save = false;
        let persisted = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice::<PersistedStore>(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                needs_save = true;
                PersistedStore {
                    next_id: 1,
                    collections: BTreeMap::new(),
                    aliases: BTreeMap::new(),
                }
            }
            Err(e) => return Err(e),
        };

        let mut store = SecretStore {
            path,
            next_id: persisted.next_id.max(1),
            collections: persisted.collections,
            aliases: persisted.aliases,
        };

        let now = now_secs();
        if !store.collections.contains_key(DEFAULT_COLLECTION_ID) {
            store.collections.insert(
                DEFAULT_COLLECTION_ID.to_string(),
                StoredCollection {
                    id: DEFAULT_COLLECTION_ID.to_string(),
                    label: DEFAULT_COLLECTION_LABEL.to_string(),
                    created: now,
                    modified: now,
                    items: BTreeMap::new(),
                },
            );
            needs_save = true;
        }

        if !store
            .aliases
            .get(DEFAULT_COLLECTION_ID)
            .is_some_and(|cid| store.collections.contains_key(cid))
        {
            store.aliases.insert(
                DEFAULT_COLLECTION_ID.to_string(),
                DEFAULT_COLLECTION_ID.to_string(),
            );
            needs_save = true;
        }

        if needs_save {
            store.save()?;
        }

        Ok(store)
    }

    /// Atomically writes the store to `<dir>/store.json` with mode `0o600`.
    pub fn save(&self) -> io::Result<()> {
        let dir = self.path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "store path has no parent directory")
        })?;
        let tmp_path = dir.join(format!(".{STORE_FILENAME}.tmp.{}", std::process::id()));

        match fs::remove_file(&tmp_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let payload = serde_json::to_vec_pretty(&PersistedStoreRef {
            next_id: self.next_id,
            collections: &self.collections,
            aliases: &self.aliases,
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;

        let write_result = (|| -> io::Result<()> {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(&payload)?;
            file.sync_all()?;
            Ok(())
        })();

        drop(file);

        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        if let Err(e) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        Ok(())
    }

    pub fn collection_ids(&self) -> Vec<String> {
        self.collections.keys().cloned().collect()
    }

    pub fn collection(&self, id: &str) -> Option<&StoredCollection> {
        self.collections.get(id)
    }

    pub fn resolve_alias(&self, alias: &str) -> Option<&str> {
        self.aliases
            .get(alias)
            .map(String::as_str)
            .filter(|id| self.collections.contains_key(*id))
    }

    pub fn aliases(&self) -> &BTreeMap<String, String> {
        &self.aliases
    }

    pub fn set_alias(&mut self, alias: &str, collection_id: Option<&str>) -> io::Result<()> {
        match collection_id {
            Some(cid) => {
                if !self.collections.contains_key(cid) {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("collection {cid} does not exist"),
                    ));
                }
                self.aliases.insert(alias.to_string(), cid.to_string());
            }
            None => {
                self.aliases.remove(alias);
            }
        }
        self.save()
    }

    pub fn create_collection(&mut self, label: &str, alias: &str) -> io::Result<(String, bool)> {
        if !alias.is_empty()
            && let Some(existing_id) = self.resolve_alias(alias).map(str::to_string)
        {
            return Ok((existing_id, false));
        }

        let id = loop {
            let candidate = format!("c{}", self.next_id);
            self.next_id += 1;
            if !self.collections.contains_key(&candidate) {
                break candidate;
            }
        };

        let now = now_secs();
        self.collections.insert(
            id.clone(),
            StoredCollection {
                id: id.clone(),
                label: label.to_string(),
                created: now,
                modified: now,
                items: BTreeMap::new(),
            },
        );

        if !alias.is_empty() {
            self.aliases.insert(alias.to_string(), id.clone());
        }

        self.save()?;
        Ok((id, true))
    }

    pub fn delete_collection(&mut self, id: &str) -> io::Result<bool> {
        if self.collections.remove(id).is_none() {
            return Ok(false);
        }
        self.aliases.retain(|_, target| target != id);
        self.save()?;
        Ok(true)
    }

    pub fn set_collection_label(&mut self, id: &str, label: String) -> io::Result<bool> {
        let Some(col) = self.collections.get_mut(id) else {
            return Ok(false);
        };
        col.label = label;
        col.modified = now_secs();
        self.save()?;
        Ok(true)
    }

    pub fn search_items(
        &self,
        collection_filter: Option<&str>,
        attrs: &BTreeMap<String, String>,
    ) -> Vec<(String, String)> {
        let mut matches = Vec::new();
        match collection_filter {
            Some(col_id) => {
                if let Some(col) = self.collections.get(col_id) {
                    collect_matching_items(col, attrs, &mut matches);
                }
            }
            None => {
                for col in self.collections.values() {
                    collect_matching_items(col, attrs, &mut matches);
                }
            }
        }
        matches
    }

    pub fn create_item(
        &mut self,
        collection_id: &str,
        label: String,
        attributes: BTreeMap<String, String>,
        secret: Vec<u8>,
        content_type: String,
        replace: bool,
    ) -> io::Result<Option<(String, bool)>> {
        let Some(col) = self.collections.get(collection_id) else {
            return Ok(None);
        };

        let now = now_secs();
        if replace
            && let Some(existing_id) = col
                .items
                .iter()
                .find(|(_, item)| item.attributes == attributes)
                .map(|(id, _)| id.clone())
        {
            let col = self.collections.get_mut(collection_id).expect("checked above");
            let item = col.items.get_mut(&existing_id).expect("checked above");
            item.label = label;
            item.secret = secret;
            item.content_type = content_type;
            item.modified = now;
            col.modified = now;
            self.save()?;
            return Ok(Some((existing_id, false)));
        }

        let new_id = loop {
            let candidate = format!("i{}", self.next_id);
            self.next_id += 1;
            if !self.collections[collection_id].items.contains_key(&candidate) {
                break candidate;
            }
        };

        let item = StoredItem {
            id: new_id.clone(),
            label,
            attributes,
            secret,
            content_type,
            created: now,
            modified: now,
        };

        let col = self.collections.get_mut(collection_id).expect("checked above");
        col.items.insert(new_id.clone(), item);
        col.modified = now;
        self.save()?;
        Ok(Some((new_id, true)))
    }

    pub fn delete_item(&mut self, collection_id: &str, item_id: &str) -> io::Result<bool> {
        let Some(col) = self.collections.get_mut(collection_id) else {
            return Ok(false);
        };
        if col.items.remove(item_id).is_none() {
            return Ok(false);
        }
        col.modified = now_secs();
        self.save()?;
        Ok(true)
    }

    pub fn item(&self, collection_id: &str, item_id: &str) -> Option<&StoredItem> {
        self.collections
            .get(collection_id)
            .and_then(|col| col.items.get(item_id))
    }

    pub fn set_item_secret(
        &mut self,
        collection_id: &str,
        item_id: &str,
        secret: Vec<u8>,
        content_type: String,
    ) -> io::Result<bool> {
        let Some(col) = self.collections.get_mut(collection_id) else {
            return Ok(false);
        };
        let Some(item) = col.items.get_mut(item_id) else {
            return Ok(false);
        };
        let now = now_secs();
        item.secret = secret;
        item.content_type = content_type;
        item.modified = now;
        col.modified = now;
        self.save()?;
        Ok(true)
    }

    pub fn set_item_label(
        &mut self,
        collection_id: &str,
        item_id: &str,
        label: String,
    ) -> io::Result<bool> {
        let Some(col) = self.collections.get_mut(collection_id) else {
            return Ok(false);
        };
        let Some(item) = col.items.get_mut(item_id) else {
            return Ok(false);
        };
        let now = now_secs();
        item.label = label;
        item.modified = now;
        col.modified = now;
        self.save()?;
        Ok(true)
    }

    pub fn set_item_attributes(
        &mut self,
        collection_id: &str,
        item_id: &str,
        attributes: BTreeMap<String, String>,
    ) -> io::Result<bool> {
        let Some(col) = self.collections.get_mut(collection_id) else {
            return Ok(false);
        };
        let Some(item) = col.items.get_mut(item_id) else {
            return Ok(false);
        };
        let now = now_secs();
        item.attributes = attributes;
        item.modified = now;
        col.modified = now;
        self.save()?;
        Ok(true)
    }
}

fn collect_matching_items(
    col: &StoredCollection,
    attrs: &BTreeMap<String, String>,
    out: &mut Vec<(String, String)>,
) {
    for item in col.items.values() {
        if attrs
            .iter()
            .all(|(k, v)| item.attributes.get(k) == Some(v))
        {
            out.push((col.id.clone(), item.id.clone()));
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(name: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "microbox_portal_secrets_test_{name}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn attrs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn store_persists_across_reload_with_0600_permissions() {
        let dir = TempDirGuard::new("persist");
        let nested = dir.path().join("nested/secrets");

        let mut store = SecretStore::load_or_init(&nested).expect("init store");
        let dir_mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(store.collection_ids(), vec!["default".to_string()]);
        assert_eq!(store.resolve_alias("default"), Some("default"));

        // Stale temp file must not block atomic save.
        let stale_tmp = nested.join(format!(".{STORE_FILENAME}.tmp.{}", std::process::id()));
        fs::write(&stale_tmp, b"stale").unwrap();

        let (item_id, created) = store
            .create_item(
                "default",
                "API Token".to_string(),
                attrs(&[("service", "microbox"), ("user", "alice")]),
                b"super-secret-value".to_vec(),
                "text/plain".to_string(),
                false,
            )
            .expect("create item")
            .expect("default collection exists");
        assert!(created);
        assert!(!stale_tmp.exists());

        let store_file = nested.join(STORE_FILENAME);
        let file_mode = fs::metadata(&store_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);

        let item = store.item("default", &item_id).unwrap();
        let debug_str = format!("{item:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("super-secret-value"));
        assert!(!debug_str.contains("115, 117"));

        let reloaded = SecretStore::load_or_init(&nested).expect("reload store");
        let reloaded_item = reloaded.item("default", &item_id).expect("persisted item");
        assert_eq!(reloaded_item, item);

        let mut updated = reloaded;
        assert!(
            updated
                .set_item_secret("default", &item_id, b"new-secret".to_vec(), "application/octet-stream".to_string())
                .unwrap()
        );
        assert!(updated.set_item_label("default", &item_id, "Updated Token".to_string()).unwrap());
        assert!(
            updated
                .set_item_attributes("default", &item_id, attrs(&[("service", "microbox"), ("user", "bob")]))
                .unwrap()
        );
        assert!(!updated.set_item_secret("missing", &item_id, vec![], "text/plain".to_string()).unwrap());
        assert!(!updated.set_item_label("default", "missing", "x".to_string()).unwrap());
        assert!(!updated.set_item_attributes("default", "missing", BTreeMap::new()).unwrap());

        let reloaded2 = SecretStore::load_or_init(&nested).expect("reload after updates");
        let item2 = reloaded2.item("default", &item_id).unwrap();
        assert_eq!(item2.label, "Updated Token");
        assert_eq!(item2.secret, b"new-secret");
        assert_eq!(item2.content_type, "application/octet-stream");
        assert_eq!(item2.attributes, attrs(&[("service", "microbox"), ("user", "bob")]));

        let mut final_store = reloaded2;
        assert!(final_store.delete_item("default", &item_id).unwrap());
        assert!(!final_store.delete_item("default", &item_id).unwrap());
        assert!(!final_store.delete_item("missing", &item_id).unwrap());

        let reloaded3 = SecretStore::load_or_init(&nested).expect("reload after delete");
        assert!(reloaded3.item("default", &item_id).is_none());
    }

    #[test]
    fn create_item_replace_and_attribute_subset_search() {
        let dir = TempDirGuard::new("search_replace");
        let mut store = SecretStore::load_or_init(dir.path()).expect("init store");
        let (work_col, _) = store.create_collection("Work", "work").unwrap();

        let missing = store
            .create_item(
                "nonexistent",
                "Missing".to_string(),
                attrs(&[("a", "1")]),
                b"x".to_vec(),
                "text/plain".to_string(),
                false,
            )
            .unwrap();
        assert_eq!(missing, None);

        let (id1, created1) = store
            .create_item(
                "default",
                "GH Alice".to_string(),
                attrs(&[("service", "github"), ("user", "alice")]),
                b"tok-1".to_vec(),
                "text/plain".to_string(),
                false,
            )
            .unwrap()
            .unwrap();
        assert!(created1);

        let (id2, created2) = store
            .create_item(
                "default",
                "GH Bob".to_string(),
                attrs(&[("service", "github"), ("user", "bob")]),
                b"tok-2".to_vec(),
                "text/plain".to_string(),
                false,
            )
            .unwrap()
            .unwrap();
        assert!(created2);

        let (id3, created3) = store
            .create_item(
                &work_col,
                "GL Alice".to_string(),
                attrs(&[("service", "gitlab"), ("user", "alice")]),
                b"tok-3".to_vec(),
                "text/plain".to_string(),
                false,
            )
            .unwrap()
            .unwrap();
        assert!(created3);

        // Subset search across all collections
        assert_eq!(
            store.search_items(None, &attrs(&[("service", "github")])),
            vec![
                ("default".to_string(), id1.clone()),
                ("default".to_string(), id2.clone()),
            ]
        );
        assert_eq!(
            store.search_items(None, &attrs(&[("user", "alice")])),
            vec![
                (work_col.clone(), id3.clone()),
                ("default".to_string(), id1.clone()),
            ]
        );
        assert_eq!(store.search_items(None, &BTreeMap::new()).len(), 3);

        // Collection-scoped search
        assert_eq!(
            store.search_items(Some(&work_col), &attrs(&[("user", "alice")])),
            vec![(work_col.clone(), id3.clone())]
        );
        assert!(store.search_items(Some("default"), &attrs(&[("service", "gitlab")])).is_empty());
        assert!(store.search_items(Some("missing"), &BTreeMap::new()).is_empty());

        // replace=false creates a duplicate even on exact attribute match
        let (dup_id, dup_created) = store
            .create_item(
                &work_col,
                "GL Alice Dup".to_string(),
                attrs(&[("service", "gitlab"), ("user", "alice")]),
                b"tok-3-dup".to_vec(),
                "text/plain".to_string(),
                false,
            )
            .unwrap()
            .unwrap();
        assert!(dup_created);
        assert_ne!(dup_id, id3);

        // replace=true requires exact attribute match, not subset
        let (subset_id, subset_created) = store
            .create_item(
                "default",
                "GH Only Service".to_string(),
                attrs(&[("service", "github")]),
                b"tok-sub".to_vec(),
                "text/plain".to_string(),
                true,
            )
            .unwrap()
            .unwrap();
        assert!(subset_created);
        assert_ne!(subset_id, id1);
        assert_ne!(subset_id, id2);

        // replace=true with exact attributes replaces existing item in place
        let (rep_id, rep_created) = store
            .create_item(
                "default",
                "GH Alice Replaced".to_string(),
                attrs(&[("service", "github"), ("user", "alice")]),
                b"tok-1-new".to_vec(),
                "application/json".to_string(),
                true,
            )
            .unwrap()
            .unwrap();
        assert!(!rep_created);
        assert_eq!(rep_id, id1);

        let replaced = store.item("default", &id1).unwrap();
        assert_eq!(replaced.label, "GH Alice Replaced");
        assert_eq!(replaced.secret, b"tok-1-new");
        assert_eq!(replaced.content_type, "application/json");
    }

    #[test]
    fn collections_aliases_and_deletion() {
        let dir = TempDirGuard::new("collections");
        let mut store = SecretStore::load_or_init(dir.path()).expect("init store");

        // Create collection with alias
        let (work_id, created) = store.create_collection("Work Keys", "work").unwrap();
        assert!(created);
        assert_eq!(store.resolve_alias("work"), Some(work_id.as_str()));

        // Re-creating with same alias returns existing collection
        let (work_id2, created2) = store.create_collection("Ignored Label", "work").unwrap();
        assert!(!created2);
        assert_eq!(work_id2, work_id);

        // Create collection without alias
        let (anon_id, created3) = store.create_collection("Scratch", "").unwrap();
        assert!(created3);
        assert_ne!(anon_id, work_id);
        assert!(!store.aliases().contains_key(""));

        // Label update
        assert!(store.set_collection_label(&work_id, "Renamed Work".to_string()).unwrap());
        assert!(!store.set_collection_label("missing", "Nope".to_string()).unwrap());
        assert_eq!(store.collection(&work_id).unwrap().label, "Renamed Work");

        // Set / clear alias
        store.set_alias("secondary", Some(&work_id)).unwrap();
        assert_eq!(store.resolve_alias("secondary"), Some(work_id.as_str()));
        assert!(store.set_alias("bad", Some("missing")).is_err());

        store.set_alias("secondary", None).unwrap();
        assert_eq!(store.resolve_alias("secondary"), None);

        // Delete collection removes aliases pointing to it
        store.set_alias("alt_work", Some(&work_id)).unwrap();
        assert!(store.delete_collection(&work_id).unwrap());
        assert!(!store.delete_collection(&work_id).unwrap());
        assert!(store.collection(&work_id).is_none());
        assert_eq!(store.resolve_alias("work"), None);
        assert_eq!(store.resolve_alias("alt_work"), None);

        // Reload preserves deletions, and ensures default collection/alias always exist
        assert!(store.delete_collection("default").unwrap());
        assert_eq!(store.resolve_alias("default"), None);

        let reloaded = SecretStore::load_or_init(dir.path()).expect("reload");
        assert!(reloaded.collection(&work_id).is_none());
        assert!(reloaded.collection(&anon_id).is_some());
        assert!(reloaded.collection("default").is_some());
        assert_eq!(reloaded.resolve_alias("default"), Some("default"));
    }
}
