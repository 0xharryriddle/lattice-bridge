//! A verifier-owned directory on a local filesystem with flock, atomic rename and hard links.

use super::{CheckedReceipt, Policy, Receipt};
use anyhow::{Context, Result, ensure};
use rustix::fs::{FlockOperation, flock};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

/// Shares one replay namespace across roster, setup and epoch changes. Only the operator may write it.
pub struct Ledger(PathBuf);

impl Ledger {
    /// The operator creates the parent directory. Opening a ledger never installs a policy.
    pub fn open(root: &Path) -> Result<Self> {
        ensure!(
            root.is_dir(),
            "ledger must be an existing verifier-owned directory"
        );
        Ok(Self(root.to_owned()))
    }

    fn namespace(&self, policy: &Policy) -> PathBuf {
        self.0.join(hex::encode(policy.namespace))
    }

    pub(super) fn receipt_path(&self, policy: &Policy, key: &[u8; 64]) -> PathBuf {
        self.namespace(policy)
            .join(format!("{}.receipt.json", hex::encode(key)))
    }

    // The lock is on the directory (which never rotates), not on the replaceable active file.
    fn locked_dir(path: &Path, operation: FlockOperation) -> Result<File> {
        let file = File::open(path).context("open installed replay namespace")?;
        flock(&file, operation).context("lock replay namespace")?;
        Ok(file)
    }

    fn active(path: &Path) -> Result<Option<(u64, [u8; 64])>> {
        let mut file = match File::open(path.join("active")) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut epoch = [0; 8];
        let mut pin = [0; 64];
        file.read_exact(&mut epoch)?;
        file.read_exact(&mut pin)?;
        ensure!(file.read(&mut [0; 1])? == 0, "invalid active policy marker");
        Ok(Some((u64::from_be_bytes(epoch), pin)))
    }

    /// Bootstrap once, or install a strictly newer epoch by compare-and-swap on the previous pin.
    /// This is a separate, operator-only operation; proof verification cannot call it.
    pub fn install(&self, policy: &Policy, previous: Option<[u8; 64]>) -> Result<()> {
        let path = self.namespace(policy);
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        // Another installer can have created the namespace without yet syncing its parent.
        File::open(&self.0)?.sync_all()?;
        let directory = Self::locked_dir(&path, FlockOperation::LockExclusive)?;
        match Self::active(&path)? {
            None => ensure!(previous.is_none(), "no active policy to replace"),
            Some((epoch, pin)) => ensure!(
                previous == Some(pin) && policy.epoch > epoch,
                "active pin mismatch or non-increasing epoch"
            ),
        }
        let mut new = NamedTempFile::new_in(&path)?;
        new.write_all(&policy.epoch.to_be_bytes())?;
        new.write_all(&policy.active_id())?;
        new.as_file().sync_all()?;
        new.persist(path.join("active"))?;
        directory.sync_all()?;
        Ok(())
    }

    pub(super) fn record(
        &self,
        policy: &Policy,
        checked: &CheckedReceipt,
        mut now: impl FnMut() -> Result<u64>,
    ) -> Result<Receipt> {
        let path = self.namespace(policy);
        let directory = Self::locked_dir(&path, FlockOperation::LockShared)?;
        ensure!(
            Self::active(&path)? == Some((policy.epoch, policy.active_id())),
            "inactive checkpoint or policy"
        );
        let accepted_at = now()?;
        ensure!(accepted_at < checked.expiry, "authorization has expired");
        let receipt = checked.receipt(accepted_at);
        let mut file = NamedTempFile::new_in(&path)?;
        serde_json::to_writer(file.as_file_mut(), &receipt)?;
        file.as_file().sync_all()?;
        // Publish the already-complete receipt, never an empty reservation or a partial write.
        let publish_at = now()?;
        ensure!(
            accepted_at <= publish_at && publish_at < checked.expiry,
            "authorization expired or clock moved backwards before receipt publication"
        );
        match file.persist_noclobber(self.receipt_path(policy, &checked.key)) {
            Ok(_) => directory
                .sync_all()
                .context("sync committed receipt; inspect ledger on failure")?,
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                anyhow::bail!("transfer already has a receipt")
            }
            Err(e) => return Err(e.into()),
        }
        Ok(receipt)
    }
}
