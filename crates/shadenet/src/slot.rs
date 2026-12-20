//! Crash-safe slot cursor shared byte-for-byte with the JavaScript client.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

pub const MAX_LIMIT: u64 = 65_535;
pub const DEFAULT_LIMIT: u64 = 8;
const STATE_VERSION: u64 = 1;
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Unavailable(String),
    Locked(String),
    Corrupt(String),
    EpochRollback { saved: u64, current: u64 },
    InvalidLimit(u64),
    Exhausted { epoch: u64, limit: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(e) => write!(f, "slot state unavailable: {e}"),
            Self::Locked(e) => write!(f, "slot state locked: {e}"),
            Self::Corrupt(e) => write!(f, "slot state corrupt: {e}"),
            Self::EpochRollback { saved, current } => {
                write!(
                    f,
                    "slot state refuses epoch rollback from {saved} to {current}"
                )
            }
            Self::InvalidLimit(k) => write!(f, "slot limit {k} is outside 1..={MAX_LIMIT}"),
            Self::Exhausted { epoch, limit } => write!(
                f,
                "epoch budget exhausted: used {limit}/{limit} slots in epoch {epoch}"
            ),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u64,
    epoch: u64,
    #[serde(rename = "nextSlot")]
    next_slot: u64,
}

fn unavailable(path: &Path, action: &str, error: impl fmt::Display) -> Error {
    Error::Unavailable(format!("{}: {action}: {error}", path.display()))
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// The default slot-state file for `key`, the same path `client/slot-state.mjs` builds.
///
/// `key` is the member's identity commitment `Poseidon1(identitySecret)` (a canonical decimal
/// field element): the same value for every tier and every staking set of one secret, and public
/// (it is what `registerIdentity` stakes), so it never writes secret material to disk. Keying by
/// the commitment rather than by the per-tier/per-set leaf gives every leaf of one secret ONE
/// per-epoch messageId budget, so two leaves can never both issue messageId 0 in an epoch and
/// reveal the secret through a shared RLN nullifier (the nullifier is `f(identitySecret, epoch,
/// rlnIdentifier, messageId)` and ignores the leaf/tier/set). `rlnIdentifier` is globally `1` and
/// not part of the record, so it is not in the name; if per-set identifiers are ever introduced
/// the key must fold it in.
///
/// The directory is `…/shade-tree/rln-slots/` and deliberately keeps that name through the ShadeNet
/// rename: a renamed binary that started from a fresh directory inside an epoch would re-issue slot
/// 0, reuse a nullifier with a different signal and get the member slashed. `SHADENET_SLOT_STATE_DIR`
/// and `SHADE_TREE_SLOT_STATE_DIR` are the same setting; setting both to different values fails
/// closed.
pub fn default_path(key: &str) -> Result<PathBuf, Error> {
    let configured = crate::env::var("SLOT_STATE_DIR").map_err(Error::Unavailable)?;
    default_path_with(
        key,
        configured.as_deref(),
        std::env::var("XDG_STATE_HOME").ok().as_deref(),
        std::env::var("LOCALAPPDATA").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
}

/// [`default_path`] with its inputs made explicit, for tests.
pub fn default_path_with(
    key: &str,
    configured: Option<&str>,
    xdg_state_home: Option<&str>,
    local_app_data: Option<&str>,
    home: Option<&str>,
) -> Result<PathBuf, Error> {
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Unavailable(
            "slot-state key is not a canonical decimal field element".into(),
        ));
    }
    let root = match configured {
        Some(value) => {
            let value = value.trim();
            if value.is_empty() || value == "0" || value.eq_ignore_ascii_case("off") {
                return Err(Error::Unavailable(
                    "SHADENET_SLOT_STATE_DIR cannot disable safety".into(),
                ));
            }
            PathBuf::from(value)
        }
        None => {
            if let Some(xdg) = xdg_state_home.filter(|value| !value.is_empty()) {
                PathBuf::from(xdg).join("shade-tree").join("rln-slots")
            } else if cfg!(windows) {
                let local = local_app_data.ok_or_else(|| {
                    Error::Unavailable("no slot state base directory is configured".into())
                })?;
                PathBuf::from(local).join("shade-tree").join("rln-slots")
            } else {
                let home = home.ok_or_else(|| {
                    Error::Unavailable("no slot state base directory is configured".into())
                })?;
                PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("shade-tree")
                    .join("rln-slots")
            }
        }
    };
    Ok(root.join(format!("{key}.json")))
}

/// Seed a per-commitment cursor from a legacy per-leaf cursor on first use (the migration from
/// leaf-keyed to commitment-keyed state). When `new` is absent and `legacy` exists, copy the
/// legacy epoch/nextSlot into `new` under `new`'s lock, so a client upgrading mid-epoch continues
/// the same member's cursor instead of restarting at messageId 0 and colliding with the proofs it
/// already made this epoch. The legacy file is left in place (a downgrade keeps working). No-op
/// when `new` already exists or `legacy` does not. Fails closed on a corrupt legacy file.
///
/// It carries forward only the leaf the caller names; a secret that proved under TWO leaves in one
/// epoch on the old binary is not retroactively merged, which is why the same secret must not be
/// used on a second set within the same epoch even after this change.
pub fn migrate_leaf_cursor(new: &Path, legacy: &Path) -> Result<(), Error> {
    // Avoid creating lock files on a cold start. Recheck under the lock.
    if load(&Disk(new))?.is_some() || load(&Disk(legacy))?.is_none() {
        return Ok(());
    }
    locked(new, &RealTime(Instant::now()), |store| {
        migrate_with(store, &Disk(legacy))
    })
}

/// An exclusive cursor transaction. Only genuine absence may return None. Implementations
/// must serialize all writers across read + replace, and durably publish the entire new
/// record before returning success. An error may leave either whole record visible.
pub trait SlotStore {
    fn read(&self) -> Result<Option<Vec<u8>>, Error>;
    fn replace(&mut self, body: &[u8]) -> Result<(), Error>;
}

struct Disk<'a>(&'a Path);
impl SlotStore for Disk<'_> {
    fn read(&self) -> Result<Option<Vec<u8>>, Error> {
        // A dangling link is not an absent cursor. Replacing any link would also
        // split a shared cursor into two independently advancing files.
        match fs::symlink_metadata(self.0) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(unavailable(self.0, "cannot stat", e)),
            Ok(m) if !m.is_file() => {
                return Err(Error::Unavailable(format!(
                    "{}: expected regular cursor file",
                    self.0.display()
                )))
            }
            _ => {}
        }
        fs::read(self.0)
            .map(Some)
            .map_err(|e| unavailable(self.0, "cannot read", e))
    }
    fn replace(&mut self, body: &[u8]) -> Result<(), Error> {
        save_bytes(self.0, body)
    }
}

fn load(store: &impl SlotStore) -> Result<Option<State>, Error> {
    let Some(raw) = store.read()? else {
        return Ok(None);
    };
    // Serde also accepts positional arrays for structs. The shared cursor format
    // is strictly an object; do not reinterpret a damaged record as a cursor.
    if !raw.trim_ascii_start().starts_with(b"{") {
        return Err(Error::Corrupt("expected cursor object".into()));
    }
    let state: State = serde_json::from_slice(&raw)
        .map_err(|e| Error::Corrupt(format!("invalid JSON or shape: {e}")))?;
    if state.version != STATE_VERSION || state.next_slot > MAX_LIMIT {
        return Err(Error::Corrupt(format!(
            "invalid version {} or nextSlot {}",
            state.version, state.next_slot
        )));
    }
    Ok(Some(state))
}

fn publish(store: &mut impl SlotStore, state: State) -> Result<(), Error> {
    let mut body =
        serde_json::to_vec_pretty(&state).map_err(|e| Error::Unavailable(e.to_string()))?;
    body.push(b'\n');
    store.replace(&body)
}

/// Seed only an absent destination. The legacy writer must have stopped before upgrading.
pub fn migrate_with(new: &mut impl SlotStore, legacy: &impl SlotStore) -> Result<(), Error> {
    if load(new)?.is_none() {
        if let Some(state) = load(legacy)? {
            publish(new, state)?;
        }
    }
    Ok(())
}

fn cursor(saved: Option<State>, epoch: u64) -> Result<u64, Error> {
    match saved {
        Some(s) if s.epoch > epoch => Err(Error::EpochRollback {
            saved: s.epoch,
            current: epoch,
        }),
        Some(s) if s.epoch == epoch => Ok(s.next_slot),
        _ => Ok(0),
    }
}

/// Informational only; never use this value as a reservation.
pub fn peek_with(store: &impl SlotStore, epoch: u64) -> Result<u64, Error> {
    cursor(load(store)?, epoch)
}

/// Read the current usage without taking the lock.
pub fn peek(path: &Path, epoch: u64) -> Result<u64, Error> {
    peek_with(&Disk(path), epoch)
}

#[cfg(test)]
fn save(path: &Path, state: State) -> Result<(), Error> {
    publish(&mut Disk(path), state)
}

static TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn save_bytes(path: &Path, body: &[u8]) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = parent(path);
    let temp = parent.join(format!(
        ".{}-{}.slot-state.tmp",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed),
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|e| unavailable(path, "cannot create temporary state", e))?;
    let result = (|| {
        file.write_all(body)
            .map_err(|e| unavailable(path, "cannot write", e))?;
        file.sync_all()
            .map_err(|e| unavailable(path, "cannot fsync", e))?;
        drop(file);
        fs::rename(&temp, path).map_err(|e| unavailable(path, "cannot replace", e))?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|e| unavailable(path, "cannot fsync parent directory", e))
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

#[cfg(windows)]
fn save_bytes(path: &Path, body: &[u8]) -> Result<(), Error> {
    let parent = parent(path);
    for attempt in 0..16 {
        let temp = parent.join(format!(
            ".{}-{}-{attempt}.slot-state.tmp",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed),
        ));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(unavailable(path, "cannot create temporary state", error)),
        };
        let result = (|| {
            file.write_all(body)
                .map_err(|e| unavailable(path, "cannot write", e))?;
            file.sync_all()
                .map_err(|e| unavailable(path, "cannot fsync", e))?;
            drop(file);
            windows_replace(&temp, path)
                .map_err(|e| unavailable(path, "cannot atomically replace", e))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        return result;
    }
    Err(Error::Unavailable(format!(
        "{}: cannot reserve a temporary state file",
        path.display()
    )))
}

#[cfg(windows)]
pub(crate) fn windows_replace(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> i32;
    }
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
fn save_bytes(path: &Path, _body: &[u8]) -> Result<(), Error> {
    Err(Error::Unavailable(format!(
        "{}: no atomic cursor storage",
        path.display()
    )))
}

/// Monotonic elapsed time bounds contention. Wall time never determines ownership.
pub trait LockClock {
    fn elapsed(&self) -> Duration;
    /// Retained for compatibility; the lock protocol does not consult this.
    fn wall(&self) -> SystemTime;
    fn wait(&self, by: Duration);
}
struct RealTime(Instant);
impl LockClock for RealTime {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
    fn wall(&self) -> SystemTime {
        SystemTime::now()
    }
    fn wait(&self, by: Duration) {
        thread::sleep(by)
    }
}

/// Exclusive writer lock for one cursor.
///
/// Mutual exclusion comes from an OS-held exclusive lock on `<cursor>.lock.guard`. The guard file
/// is never unlinked, so even a contender paused between `open` and `try_lock` contends on the
/// same inode, and the kernel drops the lock when the holder exits or crashes. Ownership never
/// depends on wall time, file age or a recorded PID.
///
/// While holding the guard, the Rust client also publishes a transient, empty regular file at
/// `<cursor>.lock`. That fences the JavaScript client, whose lock is an exclusive `mkdir` of the
/// same path. Only guard holders create or remove the regular fence, so a leftover regular fence
/// after a crash is reused, and later removed, by the next guard holder. Release removes the fence
/// before the guard handle closes.
///
/// A `<cursor>.lock` DIRECTORY belongs to the JavaScript client or to an older Rust client. It is
/// never reclaimed automatically, regardless of its age: a crashed holder of that kind leaves the
/// cursor failing closed with [`Error::Locked`] until an operator confirms no such client is
/// running and removes the directory by hand. A stale lock costs availability; guessing that a
/// lock is stale could hand two writers the same slot.
///
/// Symlinked or special guard, fence and cursor entries fail closed. As with the cursor, the
/// containing state directory must be private and stable.
struct Lock {
    _guard: File,
    fence: Option<PathBuf>,
}

fn lock_entry(path: &Path) -> Result<Option<fs::FileType>, Error> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() || m.is_dir() => Ok(Some(m.file_type())),
        Ok(_) => Err(unavailable(
            path,
            "invalid lock entry",
            "link or special file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unavailable(path, "cannot inspect lock", e)),
    }
}

impl Lock {
    fn acquire(path: &Path, clock: &impl LockClock) -> Result<Self, Error> {
        let mut name = path.as_os_str().to_os_string();
        name.push(".lock");
        let fence = PathBuf::from(&name);
        name.push(".guard");
        let guard_path = PathBuf::from(name);
        if lock_entry(&guard_path)?.is_some_and(|t| !t.is_file()) {
            return Err(unavailable(
                &guard_path,
                "invalid guard",
                "expected regular file",
            ));
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let guard = options
            .open(&guard_path)
            .map_err(|e| unavailable(path, "cannot open guard", e))?;
        // Close the check/open race: the handle must be the regular file at the guard path.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = guard
                .metadata()
                .map_err(|e| unavailable(&guard_path, "cannot inspect guard", e))?;
            let entry = fs::symlink_metadata(&guard_path)
                .map_err(|e| unavailable(&guard_path, "cannot inspect guard", e))?;
            if !entry.is_file() || (entry.dev(), entry.ino()) != (opened.dev(), opened.ino()) {
                return Err(unavailable(
                    &guard_path,
                    "invalid guard",
                    "expected regular file",
                ));
            }
        }
        let started = clock.elapsed();
        let wait = || {
            if clock.elapsed().saturating_sub(started) >= LOCK_TIMEOUT {
                return Err(Error::Locked(format!(
                    "{} remained locked for {}ms",
                    path.display(),
                    LOCK_TIMEOUT.as_millis()
                )));
            }
            clock.wait(Duration::from_millis(5));
            Ok(())
        };
        loop {
            match guard.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => wait()?,
                Err(fs::TryLockError::Error(e)) => {
                    return Err(unavailable(path, "cannot lock guard", e))
                }
            }
        }
        loop {
            match lock_entry(&fence)? {
                Some(t) if t.is_file() => {
                    // Our fence is always empty. Never discard unrelated data.
                    if fs::symlink_metadata(&fence)
                        .map_err(|e| unavailable(path, "cannot inspect fence", e))?
                        .len()
                        != 0
                    {
                        return Err(unavailable(path, "invalid fence", "expected empty file"));
                    }
                    break;
                }
                Some(_) => wait()?,
                None => match File::create_new(&fence) {
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => wait()?,
                    Err(e) => return Err(unavailable(path, "cannot create fence", e)),
                },
            }
        }
        Ok(Self {
            _guard: guard,
            fence: Some(fence),
        })
    }

    fn release(mut self, path: &Path) -> Result<(), Error> {
        fs::remove_file(self.fence.take().unwrap())
            .map_err(|e| unavailable(path, "cannot release lock", e))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // The guard handle closes only after the fence is gone.
        if let Some(fence) = self.fence.take() {
            let _ = fs::remove_file(fence);
        }
    }
}

/// Durably burn and return the next slot. The write and parent fsync happen
/// before this function returns, so a crash after allocation never rewinds it.
pub fn allocate(path: &Path, epoch: u64, limit: u64) -> Result<u64, Error> {
    allocate_with_clock(path, epoch, limit, &RealTime(Instant::now()))
}

fn locked<T>(
    path: &Path,
    clock: &impl LockClock,
    f: impl FnOnce(&mut Disk<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    fs::create_dir_all(parent(path))
        .map_err(|e| unavailable(path, "cannot create parent directory", e))?;
    let lock = Lock::acquire(path, clock)?;
    let result = f(&mut Disk(path));
    lock.release(path)?;
    result
}
/// Filesystem allocator with a caller-provided contention clock.
pub fn allocate_with_clock(
    path: &Path,
    epoch: u64,
    limit: u64,
    clock: &impl LockClock,
) -> Result<u64, Error> {
    validate_limit(limit)?;
    locked(path, clock, |store| allocate_with(store, epoch, limit))
}
fn validate_limit(limit: u64) -> Result<(), Error> {
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(Error::InvalidLimit(limit));
    }
    Ok(())
}
fn reserve(saved: Option<State>, epoch: u64, limit: u64) -> Result<(u64, State), Error> {
    let next = cursor(saved, epoch)?;
    // A higher tier of this same commitment may have advanced beyond this tier.
    if next >= limit {
        return Err(Error::Exhausted { epoch, limit });
    }
    Ok((
        next,
        State {
            version: STATE_VERSION,
            epoch,
            next_slot: next + 1,
        },
    ))
}
/// Reserve inside an exclusive transaction. A lost reply after replace burns the slot;
/// callers must reload rather than retry publication from an in-memory cursor.
pub fn allocate_with(store: &mut impl SlotStore, epoch: u64, limit: u64) -> Result<u64, Error> {
    validate_limit(limit)?;
    let (slot, state) = reserve(load(store)?, epoch, limit)?;
    publish(store, state)?;
    Ok(slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_never_rewinds_a_consumed_slot() {
        let root = std::env::temp_dir().join(format!(
            "shade-tree-egress-slot-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let path = root.join("cursor.json");
        assert_eq!(allocate(&path, 7, 2).unwrap(), 0);
        // A new allocator invocation simulates a restarted process.
        assert_eq!(allocate(&path, 7, 2).unwrap(), 1);
        assert!(matches!(
            allocate(&path, 7, 2),
            Err(Error::Exhausted { .. })
        ));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn slot_directory_survives_the_rename() {
        let leaf = "123";
        let xdg = default_path_with(leaf, None, Some("/state"), None, Some("/home/u")).unwrap();
        assert_eq!(xdg, PathBuf::from("/state/shade-tree/rln-slots/123.json"));
        if !cfg!(windows) {
            let home = default_path_with(leaf, None, None, None, Some("/home/u")).unwrap();
            assert_eq!(
                home,
                PathBuf::from("/home/u/.local/state/shade-tree/rln-slots/123.json")
            );
        }
        let explicit = default_path_with(leaf, Some("/x"), Some("/state"), None, None).unwrap();
        assert_eq!(explicit, PathBuf::from("/x/123.json"));
        for off in ["", "0", "off", "OFF"] {
            assert!(default_path_with(leaf, Some(off), None, None, Some("/h")).is_err());
        }
        assert!(default_path_with("0xabc", None, None, None, Some("/h")).is_err());
        // Both env prefixes name the same setting; a conflict must fail closed, never pick one.
        assert!(
            crate::env::resolve("SLOT_STATE_DIR", Some("/a".into()), Some("/b".into())).is_err()
        );
    }

    #[derive(Default)]
    struct FastClock(std::cell::Cell<Duration>);
    impl LockClock for FastClock {
        fn elapsed(&self) -> Duration {
            self.0.get()
        }
        fn wall(&self) -> SystemTime {
            panic!("ownership must not depend on wall time")
        }
        fn wait(&self, by: Duration) {
            self.0.set(self.elapsed() + by);
        }
    }

    #[test]
    fn paused_guard_cannot_be_displaced_before_or_after_fencing() {
        let root = scratch_dir("pause");
        let path = root.join("cursor");
        let fence = root.join("cursor.lock");
        let guard = File::create_new(root.join("cursor.lock.guard")).unwrap();
        guard.try_lock().unwrap(); // suspended before publishing the fence
        let contend = || {
            thread::scope(|scope| {
                scope
                    .spawn(|| {
                        let clock = FastClock::default();
                        assert!(matches!(
                            allocate_with_clock(&path, 9, 4, &clock),
                            Err(Error::Locked(_))
                        ));
                        assert_eq!(clock.elapsed(), LOCK_TIMEOUT);
                    })
                    .join()
                    .unwrap()
            })
        };
        contend();
        assert!(!fence.exists());
        drop(guard);
        let holder = Lock::acquire(&path, &FastClock::default()).unwrap();
        contend();
        assert!(fence.is_file());
        assert_eq!(allocate_with(&mut Disk(&path), 9, 4), Ok(0));
        drop(holder);
        assert!(!fence.exists());
        // Simulate a crash leaving a fence but no kernel owner.
        File::create_new(&fence).unwrap();
        assert_eq!(allocate(&path, 9, 4), Ok(1));
        assert!(!fence.exists());
        assert_eq!(peek(&path, 9), Ok(2));
        assert_eq!(peek(&path, 10), Ok(0));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn process_exit_releases_guard_but_never_rewinds_cursor() {
        const CHILD: &str = "SHADENET_TEST_GUARD_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let path = PathBuf::from(root).join("cursor");
            let clock = FastClock::default();
            if !path.exists() {
                assert!(matches!(
                    allocate_with_clock(&path, 7, 4, &clock),
                    Err(Error::Locked(_))
                ));
            } else {
                let holder = Lock::acquire(&path, &clock).unwrap();
                assert_eq!(allocate_with(&mut Disk(&path), 7, 4), Ok(1));
                // Skip Drop: only process exit can free this handle.
                std::mem::forget(holder);
            }
            return;
        }
        let root = scratch_dir("child");
        let path = root.join("cursor");
        let run_child = || {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "slot::tests::process_exit_releases_guard_but_never_rewinds_cursor",
                ])
                .env(CHILD, &root)
                .status()
                .unwrap();
            assert!(status.success());
        };
        let holder = Lock::acquire(&path, &FastClock::default()).unwrap();
        run_child();
        assert_eq!(allocate_with(&mut Disk(&path), 7, 4), Ok(0));
        holder.release(&path).unwrap();
        run_child();
        assert!(root.join("cursor.lock").is_file());
        assert_eq!(allocate(&path, 7, 4), Ok(2));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_guard_fence_and_cursor_fail_closed() {
        let root = scratch_dir("links");
        let path = root.join("cursor");
        let target = root.join("missing");
        for link in [
            root.join("cursor.lock.guard"),
            root.join("cursor.lock"),
            path.clone(),
        ] {
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(matches!(allocate(&path, 1, 2), Err(Error::Unavailable(_))));
            assert!(link.is_symlink());
            assert!(!target.exists());
            fs::remove_file(link).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn independent_handles_never_hand_two_callers_the_same_slot() {
        use std::sync::{Arc, Barrier};

        for attempt in 0..8 {
            let root = std::env::temp_dir().join(format!(
                "shadenet-slot-race-{}-{}-{attempt}",
                std::process::id(),
                TEMP_ID.fetch_add(1, Ordering::Relaxed)
            ));
            let path = root.join("cursor.json");
            fs::create_dir_all(&root).unwrap();
            let lock = root.join("cursor.json.lock");
            let threads = 8;
            let barrier = Arc::new(Barrier::new(threads));
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    let path = path.clone();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        allocate(&path, 42, 65_535)
                    })
                })
                .collect();

            let mut slots = Vec::new();
            for handle in handles {
                if let Ok(slot) = handle.join().unwrap() {
                    slots.push(slot);
                }
            }
            slots.sort_unstable();
            let mut unique = slots.clone();
            unique.dedup();
            assert_eq!(
                slots, unique,
                "two callers were handed the same slot under contention: {slots:?}"
            );
            // Every thread allocated (the big limit never exhausts): slots are exactly 0..threads.
            assert_eq!(
                slots,
                (0..threads as u64).collect::<Vec<_>>(),
                "attempt {attempt}"
            );
            assert!(!lock.exists(), "the fence is released");
            let _ = fs::remove_dir_all(root);
        }
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "shadenet-slot-{tag}-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn two_leaves_of_one_secret_share_one_per_epoch_budget() {
        // #B: before the fix each leaf had its own `<leaf>.json`, so both started at messageId 0
        // in an epoch and a cross-set pair revealed the secret. Keyed by the commitment, both
        // leaves resolve to ONE file, so the second leaf continues the cursor instead of reusing
        // messageId 0. A tier-1 leaf and a tier-8 leaf of one secret, same commitment:
        let dir = scratch_dir("shared-budget");
        let commitment = "42";
        let path =
            default_path_with(commitment, Some(dir.to_str().unwrap()), None, None, None).unwrap();
        // The new one-tier (limit 8) set proves first: messageIds 0,1,2.
        assert_eq!(allocate(&path, 100, 8).unwrap(), 0);
        assert_eq!(allocate(&path, 100, 8).unwrap(), 1);
        assert_eq!(allocate(&path, 100, 8).unwrap(), 2);
        // The old tier-1 leaf of the SAME secret, same epoch, same file: messageId 0 is gone, and
        // tier 1 is already past its one slot -> exhausted, never a second messageId 0.
        assert!(matches!(
            allocate(&path, 100, 1),
            Err(Error::Exhausted {
                epoch: 100,
                limit: 1
            })
        ));
        // Next epoch both tiers start fresh at 0 against the shared cursor.
        assert_eq!(allocate(&path, 101, 1).unwrap(), 0);
        assert!(matches!(allocate(&path, 101, 8), Ok(1)));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_higher_tier_cursor_exhausts_a_lower_tier_rather_than_reporting_corruption() {
        // nextSlot past this tier's limit (a higher-tier leaf of the same secret advanced it) is
        // exhaustion, not a corrupt file; only beyond the RLN range is corrupt.
        let dir = scratch_dir("cross-tier");
        let path = default_path_with("7", Some(dir.to_str().unwrap()), None, None, None).unwrap();
        for expected in 0..6 {
            assert_eq!(allocate(&path, 5, 8).unwrap(), expected);
        }
        // Cursor is now 6; a tier-1 and tier-4 proof are both exhausted (<= 6 spent), no reuse.
        assert!(matches!(
            allocate(&path, 5, 1),
            Err(Error::Exhausted { .. })
        ));
        assert!(matches!(
            allocate(&path, 5, 4),
            Err(Error::Exhausted { .. })
        ));
        // A file beyond the RLN range is still corrupt.
        save(
            &path,
            State {
                version: STATE_VERSION,
                epoch: 5,
                next_slot: MAX_LIMIT + 1,
            },
        )
        .unwrap();
        assert!(matches!(allocate(&path, 5, 8), Err(Error::Corrupt(_))));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn migrate_seeds_the_new_cursor_from_the_legacy_leaf_file_once() {
        // A client upgrading mid-epoch: the legacy per-leaf file has advanced to nextSlot 2; the
        // new per-commitment file must continue at 2, never restart at 0 (which would reuse the
        // member's own messageId 0,1 with new signals and slash).
        let dir = scratch_dir("migrate");
        let legacy =
            default_path_with("111", Some(dir.to_str().unwrap()), None, None, None).unwrap();
        let new = default_path_with("222", Some(dir.to_str().unwrap()), None, None, None).unwrap();
        assert_eq!(allocate(&legacy, 7, 8).unwrap(), 0);
        assert_eq!(allocate(&legacy, 7, 8).unwrap(), 1);
        assert!(!new.exists());
        migrate_leaf_cursor(&new, &legacy).unwrap();
        assert_eq!(peek(&new, 7).unwrap(), 2);
        assert_eq!(
            allocate(&new, 7, 8).unwrap(),
            2,
            "continues, never reissues 0 or 1"
        );
        // Idempotent and non-destructive: re-running does not overwrite the advanced new cursor,
        // and the legacy file is left in place for a downgrade.
        assert_eq!(allocate(&new, 7, 8).unwrap(), 3);
        migrate_leaf_cursor(&new, &legacy).unwrap();
        assert_eq!(peek(&new, 7).unwrap(), 4);
        assert!(legacy.exists());
        // No legacy file: a fresh start, no error.
        let fresh =
            default_path_with("333", Some(dir.to_str().unwrap()), None, None, None).unwrap();
        let absent =
            default_path_with("444", Some(dir.to_str().unwrap()), None, None, None).unwrap();
        migrate_leaf_cursor(&fresh, &absent).unwrap();
        assert!(!fresh.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_cursor_is_named_by_the_identity_commitment_shared_with_js() {
        // The shared fixture (testdata/identity/vectors.json) pins the identity commitment; the
        // cursor filename is `<commitment>.json`, the same basename the JS client builds
        // (packages/node/client/slot-state.selftest.mjs asserts the other half).
        let vectors: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/identity/vectors.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let commitment = vectors["identityCommitment"].as_str().unwrap();
        let path = default_path_with(commitment, Some("/state"), None, None, None).unwrap();
        assert_eq!(path, PathBuf::from(format!("/state/{commitment}.json")));
    }
}
