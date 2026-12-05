//! What of an artifact job outlives the router: the shim's job id.
//!
//! An artifact job runs on its shim for minutes, and a router restarted under
//! it — an adoption, a rollout, a crash — used to forget it. The shim kept
//! generating with nobody polling, its one slot held; the caller was told
//! `not_found` and submitted again, and the shim refused the new submission
//! as busy until the orphan finished. The work was done twice, or not at all.
//!
//! So once a shim *accepts* a job, the router writes a [`Marker`]: the
//! identifiers it needs to find the job again, and nothing a caller sent. On
//! startup each marker becomes the same job, `running`, under the same
//! identifier, and a worker follows the shim's job to its end rather than
//! submitting anything (`jobs::resume_running`). The marker is removed when
//! the run ends, whichever way it ends.
//!
//! # What is not recorded
//!
//! The prompt, the inputs and the options: once the shim accepted them they
//! are its business, and a prompt on disk is a prompt that outlives its
//! retention. A job still *queued* at a restart is not recorded either. It
//! has no shim job to find, so it is `not_found` after the restart as before,
//! and the caller submits it again.
//!
//! # Bounds
//!
//! One marker per artifact job a shim has accepted and the router has not yet
//! seen end, which `job_workers` bounds. At startup at most [`MAX_MARKERS`]
//! are read, each at most [`MAX_MARKER_BYTES`]; anything else in the
//! directory, or a marker that does not parse, is removed.

use crate::jobs::JobId;
use hypellm_adapters::job::ProviderJobId;
use hypellm_core::admission::PriorityClass;
use hypellm_core::ids::{AliasId, PrincipalId, RequestId, TargetId, TenantId};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use wire_json::{Limits, Value};

/// The most markers read at startup.
pub const MAX_MARKERS: usize = 256;

/// The most bytes one marker may have.
pub const MAX_MARKER_BYTES: u64 = 4096;

/// The format, so a router reading a marker another version wrote refuses
/// it rather than misreading it.
const VERSION: u64 = 1;

/// An accepted artifact job, as a restarted router finds it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    /// The router's job.
    pub job: JobId,
    /// Whose it is: the job is readable by this tenant and no other.
    pub tenant: TenantId,
    /// Who submitted it.
    pub principal: PrincipalId,
    /// The alias it was submitted for.
    pub alias: AliasId,
    /// The target whose shim accepted it.
    pub target: TargetId,
    /// The shim's identifier for it.
    pub shim_job: ProviderJobId,
    /// The request it was submitted as, for correlation in the log.
    pub request_id: RequestId,
    /// Its priority class.
    pub class: PriorityClass,
    /// When it was submitted, in wall milliseconds.
    pub created_wall_ms: u64,
    /// When its patience runs out, in wall milliseconds. Wall time, because
    /// the monotonic clock does not survive the restart this is read after.
    pub deadline_wall_ms: u64,
}

impl Marker {
    /// The marker as it is written.
    #[must_use]
    pub fn to_json(&self) -> String {
        wire_json::to_string(&wire_json::object(vec![
            ("version", Value::from(VERSION)),
            ("job", Value::from(self.job.as_str())),
            ("tenant", Value::from(self.tenant.as_str())),
            ("principal", Value::from(self.principal.as_str())),
            ("alias", Value::from(self.alias.as_str())),
            ("target", Value::from(self.target.as_str())),
            ("shim_job", Value::from(self.shim_job.as_str())),
            ("request_id", Value::from(self.request_id.to_string())),
            ("class", Value::from(self.class.as_str())),
            ("created_wall_ms", Value::from(self.created_wall_ms)),
            ("deadline_wall_ms", Value::from(self.deadline_wall_ms)),
        ]))
    }

    /// Read a marker, every identifier validated as it would be from a
    /// request: the file is under the state directory, but what it names
    /// still reaches a path and a URL.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let value = wire_json::parse(bytes, &Limits::DEFAULT).ok()?;
        let text = |key: &str| value.get(key).and_then(Value::as_str);
        let number = |key: &str| value.get(key).and_then(Value::as_u64);
        if number("version")? != VERSION {
            return None;
        }
        Some(Self {
            job: JobId::parse(text("job")?)?,
            tenant: TenantId::new(text("tenant")?).ok()?,
            principal: PrincipalId::new(text("principal")?).ok()?,
            alias: AliasId::new(text("alias")?).ok()?,
            target: TargetId::new(text("target")?).ok()?,
            shim_job: ProviderJobId::parse(text("shim_job")?)?,
            request_id: RequestId::parse(text("request_id")?).ok()?,
            class: PriorityClass::parse(text("class")?)?,
            created_wall_ms: number("created_wall_ms")?,
            deadline_wall_ms: number("deadline_wall_ms")?,
        })
    }
}

/// The directory markers live in: `<state_dir>/jobs-running/`.
///
/// Beside the part spool rather than in it, because the spool is emptied at
/// startup and these must be read first.
#[derive(Debug)]
pub struct Markers {
    dir: PathBuf,
}

impl Markers {
    /// Open the directory, creating it.
    ///
    /// # Errors
    ///
    /// The directory cannot be created.
    pub fn open(state_dir: &Path) -> io::Result<Self> {
        let dir = state_dir.join("jobs-running");
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, job: &JobId) -> PathBuf {
        // A `JobId` is `job_` and 32 lowercase hex digits: a file name.
        self.dir.join(job.as_str())
    }

    /// Write `marker`, whole or not at all, and durably: a marker a crash
    /// left half-written is a job nobody can find.
    ///
    /// # Errors
    ///
    /// The file cannot be written.
    pub fn write(&self, marker: &Marker) -> io::Result<()> {
        let partial = self.dir.join(format!(".{}.part", marker.job.as_str()));
        {
            let mut file = std::fs::File::create(&partial)?;
            file.write_all(marker.to_json().as_bytes())?;
            file.sync_all()?;
        }
        std::fs::rename(&partial, self.path(&marker.job))?;
        std::fs::File::open(&self.dir)?.sync_all()
    }

    /// Remove `job`'s marker. Missing is not an error: a run that never got
    /// as far as acceptance wrote none.
    pub fn remove(&self, job: &JobId) {
        let _ = std::fs::remove_file(self.path(job));
    }

    /// Every marker left by the previous process, oldest submission first.
    /// Anything in the directory that is not a well-formed marker under its
    /// own name is removed, and past [`MAX_MARKERS`] the rest are too.
    #[must_use]
    pub fn load(&self) -> Vec<Marker> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut markers = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let marker = (markers.len() < MAX_MARKERS)
                .then(|| read_bounded(&path))
                .flatten()
                .and_then(|bytes| Marker::parse(&bytes))
                .filter(|m| entry.file_name().to_str() == Some(m.job.as_str()));
            match marker {
                Some(marker) => markers.push(marker),
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        markers.sort_by_key(|m| m.created_wall_ms);
        markers
    }
}

fn read_bounded(path: &Path) -> Option<Vec<u8>> {
    let file = std::fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_MARKER_BYTES.saturating_add(1)).read_to_end(&mut bytes).ok()?;
    (u64::try_from(bytes.len()).ok()? <= MAX_MARKER_BYTES).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker() -> Marker {
        Marker {
            job: JobId::parse("job_0123456789abcdef0123456789abcdef").unwrap(),
            tenant: TenantId::new("acme").unwrap(),
            principal: PrincipalId::new("svc:test").unwrap(),
            alias: AliasId::new("mesh").unwrap(),
            target: TargetId::new("trellis:img3d").unwrap(),
            shim_job: ProviderJobId::parse("sim_0001").unwrap(),
            request_id: RequestId::from_u128(7),
            class: PriorityClass::Batch,
            created_wall_ms: 1_000,
            deadline_wall_ms: 61_000,
        }
    }

    fn dir() -> PathBuf {
        let bytes = hypellm_crypto::random::bytes::<8>().unwrap();
        let dir = std::env::temp_dir().join(format!("hypellm-markers-{}", hypellm_crypto::hex::encode(&bytes)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_marker_reads_back_as_written_and_nothing_else_survives_the_load() {
        let state = dir();
        let markers = Markers::open(&state).unwrap();
        markers.write(&marker()).unwrap();
        let running = state.join("jobs-running");
        // A marker under another job's name, a malformed one, an oversized
        // one, and a half-written one a crash left behind.
        let mut renamed = marker();
        renamed.job = JobId::parse("job_ffffffffffffffffffffffffffffffff").unwrap();
        std::fs::write(running.join("job_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"), renamed.to_json()).unwrap();
        std::fs::write(running.join("job_dddddddddddddddddddddddddddddddd"), b"{\"version\":1").unwrap();
        std::fs::write(running.join("big"), vec![b' '; 8192]).unwrap();
        std::fs::write(running.join(".job_0123456789abcdef0123456789abcdef.part"), b"{").unwrap();

        assert_eq!(markers.load(), vec![marker()]);
        let left: Vec<_> = std::fs::read_dir(&running).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("job_0123456789abcdef0123456789abcdef")]);

        markers.remove(&marker().job);
        assert!(markers.load().is_empty());
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn a_marker_naming_a_path_or_another_version_is_refused() {
        let mut text = marker().to_json();
        assert!(Marker::parse(text.as_bytes()).is_some());
        text = text.replace("\"sim_0001\"", "\"../../etc\"");
        assert!(Marker::parse(text.as_bytes()).is_none());
        let other = marker().to_json().replace("\"version\":1", "\"version\":2");
        assert!(Marker::parse(other.as_bytes()).is_none());
    }
}
