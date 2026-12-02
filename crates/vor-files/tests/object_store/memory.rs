//! Independent adapter used to prove the port needs no paths or raw files.
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Cursor, Read},
    sync::{Arc, Mutex},
};
use vor_files::{
    objects::{
        AvailableBytes, ObjectId, ObjectLength, ObjectOffset, ObjectStore, ObjectWriter,
        PreparedObject, StageId, StagedObject,
    },
    record::Ciphertext,
    transfer::Durability,
};

#[derive(Default)]
struct State {
    objects: BTreeMap<ObjectId, Vec<u8>>,
    stages: BTreeSet<StageId>,
}
#[derive(Default, Clone)]
pub struct Memory(Arc<Mutex<State>>);
impl ObjectStore for Memory {
    fn read(&self, id: ObjectId, offset: ObjectOffset) -> io::Result<Box<dyn Read + Send>> {
        let bytes = self
            .0
            .lock()
            .unwrap()
            .objects
            .get(&id)
            .cloned()
            .ok_or(io::ErrorKind::NotFound)?;
        let mut reader = Cursor::new(bytes);
        reader.set_position(offset.bytes());
        Ok(Box::new(reader))
    }
    fn resume(&self, id: ObjectId) -> io::Result<Box<dyn ObjectWriter>> {
        self.0.lock().unwrap().objects.entry(id).or_default();
        Ok(Box::new(Writer {
            store: self.clone(),
            id,
            at: 0,
        }))
    }
    fn stage(&self, token: StageId) -> io::Result<Box<dyn StagedObject>> {
        if !self.0.lock().unwrap().stages.insert(token) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(Box::new(Stage {
            store: self.clone(),
            token,
            bytes: Vec::new(),
        }))
    }
    fn list(&self) -> io::Result<Vec<ObjectId>> {
        Ok(self.0.lock().unwrap().objects.keys().copied().collect())
    }
    fn remove(&self, id: ObjectId) -> io::Result<()> {
        self.0.lock().unwrap().objects.remove(&id);
        Ok(())
    }
    fn available(&self) -> io::Result<AvailableBytes> {
        Ok(AvailableBytes::new(u64::MAX))
    }
    fn recover(&self, retained: &BTreeSet<ObjectId>) -> io::Result<()> {
        let mut state = self.0.lock().unwrap();
        state.objects.retain(|id, _| retained.contains(id));
        state.stages.clear();
        Ok(())
    }
}
struct Writer {
    store: Memory,
    id: ObjectId,
    at: usize,
}
impl Read for Writer {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let state = self.store.0.lock().unwrap();
        let bytes = state.objects.get(&self.id).ok_or(io::ErrorKind::NotFound)?;
        let count = out.len().min(bytes.len().saturating_sub(self.at));
        out[..count].copy_from_slice(&bytes[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}
impl ObjectWriter for Writer {
    fn len(&self) -> io::Result<ObjectLength> {
        ObjectLength::new(self.store.0.lock().unwrap().objects[&self.id].len() as u64)
            .map_err(io::Error::from)
    }
    fn truncate(&mut self, length: ObjectLength) -> io::Result<()> {
        let mut state = self.store.0.lock().unwrap();
        let bytes = state
            .objects
            .get_mut(&self.id)
            .ok_or(io::ErrorKind::NotFound)?;
        let length = usize::try_from(length.bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
        if length > bytes.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        bytes.truncate(length);
        self.at = length;
        Ok(())
    }
    fn append(&mut self, ciphertext: &Ciphertext) -> io::Result<()> {
        let mut state = self.store.0.lock().unwrap();
        let bytes = state
            .objects
            .get_mut(&self.id)
            .ok_or(io::ErrorKind::NotFound)?;
        bytes.extend_from_slice(ciphertext.as_bytes());
        self.at = bytes.len();
        Ok(())
    }
    fn sync(&mut self) -> io::Result<Durability> {
        Ok(Durability::Durable)
    }
}
struct Stage {
    store: Memory,
    token: StageId,
    bytes: Vec<u8>,
}
impl StagedObject for Stage {
    fn flush(self: Box<Self>) -> io::Result<Box<dyn PreparedObject>> {
        Ok(Box::new(PreparedStage(*self)))
    }
    fn append(&mut self, ciphertext: &Ciphertext) -> io::Result<()> {
        self.bytes.extend_from_slice(ciphertext.as_bytes());
        Ok(())
    }
}
struct PreparedStage(Stage);
impl PreparedObject for PreparedStage {
    fn publish(mut self: Box<Self>, destination: ObjectId) -> io::Result<Durability> {
        let Stage { store, bytes, .. } = &mut self.0;
        let mut state = store.0.lock().unwrap();
        if state.objects.contains_key(&destination) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.objects.insert(destination, std::mem::take(bytes));
        Ok(Durability::Durable)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        self.store.0.lock().unwrap().stages.remove(&self.token);
    }
}
