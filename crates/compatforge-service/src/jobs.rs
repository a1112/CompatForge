use crate::model::{
    JobAssessment, JobKind, JobPollResult, JobRecord, JobRequest, JobStatus, MAX_JOB_EVENTS, MAX_POLL_MILLISECONDS,
};
use crate::registry::{now_milliseconds, Registry, RegistryError};
use compatforge_domain::{
    CoreConfig, CpuArchitecture, ExecutableMode, ExecutableRequest, LaunchConstraints, LaunchRequest, NetworkPolicy,
    RuntimeEvent, RuntimeEventKind, SCHEMA_VERSION_V1,
};
use compatforge_inspect::PeArchitecture;
use compatforge_orchestrator::PreparedLaunch;
use compatforge_process::{EventPoll, LaunchHandle, ProcessSupervisor};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::Duration;

static JOB_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(crate) struct JobManager {
    registry: Arc<Registry>,
    config: Arc<CoreConfig>,
    active: Mutex<HashMap<String, ActiveJob>>,
}

struct ActiveJob {
    handle: Arc<LaunchHandle>,
    poll_lock: Arc<Mutex<()>>,
    record: JobRecord,
    cancel_requested: bool,
}

impl JobManager {
    pub(crate) fn new(registry: Arc<Registry>, config: Arc<CoreConfig>) -> Self {
        Self {
            registry,
            config,
            active: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn submit(&self, request: JobRequest) -> Result<JobRecord, JobError> {
        request.validate().map_err(JobError::Model)?;
        let settings = self.registry.read_settings().map_err(JobError::Registry)?;
        let active_count = self
            .lock_active()?
            .values()
            .filter(|active| !active.record.status.is_terminal())
            .count();
        if active_count >= usize::from(settings.maximum_parallel_jobs) {
            return Err(JobError::Conflict("maximum parallel jobs reached"));
        }

        let application = self
            .registry
            .get_application(&request.application_id)
            .map_err(JobError::Registry)?
            .application;
        self.registry
            .create_bottle(&application.bottle_id)
            .map_err(JobError::Registry)?;

        let job_id = next_job_id();
        let now = now_milliseconds();
        let mut record = JobRecord {
            schema_version: SCHEMA_VERSION_V1.into(),
            id: job_id.clone(),
            application_id: application.id.clone(),
            kind: request.kind,
            status: JobStatus::Preparing,
            created_at_milliseconds: now,
            updated_at_milliseconds: now,
            inspection: None,
            launch_plan: None,
            events: Vec::new(),
            assessment: None,
            error: None,
        };
        self.registry.write_job(&record).map_err(JobError::Registry)?;

        let start_result = (|| {
            let resolved = self.resolve_launch(&application, &request)?;
            let inspection =
                crate::inspect_executable(&resolved.source).map_err(|error| JobError::Inspection(error.to_string()))?;
            let architecture = map_architecture(inspection.architecture)?;
            let launch_request = LaunchRequest {
                schema_version: SCHEMA_VERSION_V1.into(),
                request_id: job_id.clone(),
                bottle_id: application.bottle_id.clone(),
                recipe_id: Some(application.id.clone()),
                executable: ExecutableRequest {
                    path: resolved.source.to_string_lossy().into_owned(),
                    architecture,
                    mode: resolved.executable.mode,
                    sha256: resolved.executable.sha256,
                },
                arguments: resolved.arguments,
                environment: resolved.environment,
                constraints: LaunchConstraints {
                    allow_virtual_machine: false,
                    allow_remote: false,
                    requires_kernel_driver: false,
                    requires_direct_x12: false,
                    network_policy: NetworkPolicy::Deny,
                    required_capabilities: Vec::new(),
                },
            };
            let prepared = PreparedLaunch::prepare(&self.config, &resolved.source, &launch_request)
                .map_err(|error| JobError::Preparation(error.to_string()))?;
            record.inspection = Some(serde_json::to_value(prepared.inspection()).map_err(JobError::Serialization)?);
            record.launch_plan = Some(serde_json::to_value(prepared.plan()).map_err(JobError::Serialization)?);
            record.updated_at_milliseconds = now_milliseconds();
            self.registry.write_job(&record).map_err(JobError::Registry)?;
            let plan = prepared
                .authorize(&self.config)
                .map_err(|error| JobError::Preparation(error.to_string()))?;
            ProcessSupervisor::start(plan).map_err(|error| JobError::Process(error.to_string()))
        })();

        match start_result {
            Ok(handle) => {
                record.status = JobStatus::Running;
                record.updated_at_milliseconds = now_milliseconds();
                self.registry.write_job(&record).map_err(JobError::Registry)?;
                self.lock_active()?.insert(
                    job_id,
                    ActiveJob {
                        handle: Arc::new(handle),
                        poll_lock: Arc::new(Mutex::new(())),
                        record: record.clone(),
                        cancel_requested: false,
                    },
                );
                Ok(record)
            }
            Err(error) => {
                record.status = JobStatus::Failed;
                record.error = Some(error.to_string());
                record.updated_at_milliseconds = now_milliseconds();
                self.registry.write_job(&record).map_err(JobError::Registry)?;
                Err(error)
            }
        }
    }

    pub(crate) fn poll(&self, id: &str, timeout_milliseconds: u64) -> Result<JobPollResult, JobError> {
        if timeout_milliseconds > MAX_POLL_MILLISECONDS {
            return Err(JobError::Invalid("poll timeout exceeds 30000 milliseconds"));
        }
        let poll_lock = self.lock_active()?.get(id).map(|job| Arc::clone(&job.poll_lock));
        let Some(poll_lock) = poll_lock else {
            return self.poll_stored_job(id);
        };
        // Apply each batch in receive order, including when callers poll the same job concurrently.
        let _poll_guard = match poll_lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return self.poll_stored_job(id),
            Err(TryLockError::Poisoned(_)) => return Err(JobError::Conflict("job poll lock is poisoned")),
        };
        let handle = self.lock_active()?.get(id).map(|job| Arc::clone(&job.handle));
        let Some(handle) = handle else {
            return self.poll_stored_job(id);
        };

        let mut new_events = Vec::new();
        let mut timeout = Duration::from_millis(timeout_milliseconds);
        let stream_exhausted = loop {
            // Completion is published after the supervisor sends its final event. Its
            // handle can keep the channel open even when no more events can arrive.
            let finished = handle.is_finished();
            let wait = if finished { Duration::ZERO } else { timeout };
            match handle.next_event(wait) {
                EventPoll::Event(event) => {
                    new_events.push(event);
                    if new_events.len() == 64 {
                        break false;
                    }
                    timeout = Duration::ZERO;
                }
                EventPoll::Timeout => break finished,
                EventPoll::Closed => break true,
            }
        };

        let mut active = self.lock_active()?;
        let state = active
            .get_mut(id)
            .ok_or(JobError::Conflict("job changed while polling"))?;
        apply_polled_events(&mut state.record, state.cancel_requested, &new_events, stream_exhausted);
        if state.record.events.len() > MAX_JOB_EVENTS {
            let excess = state.record.events.len() - MAX_JOB_EVENTS;
            state.record.events.drain(..excess);
        }
        state.record.updated_at_milliseconds = now_milliseconds();
        self.registry.write_job(&state.record).map_err(JobError::Registry)?;
        let job = state.record.clone();
        let stream_ended = job.status.is_terminal();
        if stream_ended {
            active.remove(id);
        }
        Ok(JobPollResult {
            job,
            events: new_events,
            stream_ended,
        })
    }

    fn poll_stored_job(&self, id: &str) -> Result<JobPollResult, JobError> {
        let job = self.registry.read_job(id).map_err(JobError::Registry)?;
        let stream_ended = job.status.is_terminal();
        Ok(JobPollResult {
            job,
            events: Vec::new(),
            stream_ended,
        })
    }

    pub(crate) fn cancel(&self, id: &str) -> Result<JobRecord, JobError> {
        let handle = {
            let mut active = self.lock_active()?;
            let state = active.get_mut(id).ok_or_else(|| match self.registry.read_job(id) {
                Ok(job) if job.status.is_terminal() => JobError::Conflict("job is already terminal"),
                Ok(_) => JobError::Conflict("job is not active in this service process"),
                Err(error) => JobError::Registry(error),
            })?;
            state.cancel_requested = true;
            state.record.status = JobStatus::Cancelling;
            state.record.updated_at_milliseconds = now_milliseconds();
            self.registry.write_job(&state.record).map_err(JobError::Registry)?;
            Arc::clone(&state.handle)
        };
        handle
            .terminate()
            .map_err(|error| JobError::Process(error.to_string()))?;
        self.registry.read_job(id).map_err(JobError::Registry)
    }

    pub(crate) fn assess(&self, id: &str, mut assessment: JobAssessment) -> Result<JobRecord, JobError> {
        assessment.validate().map_err(JobError::Model)?;
        assessment.assessed_at_milliseconds = now_milliseconds();
        let mut active = self.lock_active()?;
        if let Some(state) = active.get_mut(id) {
            state.record.assessment = Some(assessment);
            state.record.updated_at_milliseconds = now_milliseconds();
            self.registry.write_job(&state.record).map_err(JobError::Registry)?;
            return Ok(state.record.clone());
        }
        drop(active);
        let mut record = self.registry.read_job(id).map_err(JobError::Registry)?;
        record.assessment = Some(assessment);
        record.updated_at_milliseconds = now_milliseconds();
        self.registry.write_job(&record).map_err(JobError::Registry)?;
        Ok(record)
    }

    pub(crate) fn shutdown(&self) {
        let handles = self
            .lock_active()
            .map(|active| active.values().map(|job| Arc::clone(&job.handle)).collect::<Vec<_>>())
            .unwrap_or_default();
        for handle in handles {
            let _ = handle.terminate();
        }
    }

    fn resolve_launch(
        &self,
        application: &crate::model::ApplicationDefinition,
        request: &JobRequest,
    ) -> Result<ResolvedLaunch, JobError> {
        match request.kind {
            JobKind::Install => {
                let installer = application
                    .installer
                    .as_ref()
                    .ok_or(JobError::Conflict("application has no installer definition"))?;
                let source = PathBuf::from(
                    request
                        .executable_path
                        .as_deref()
                        .ok_or(JobError::Invalid("install job has no executable path"))?,
                );
                let actual_name = source.file_name().and_then(|value| value.to_str());
                if !actual_name.is_some_and(|name| name.eq_ignore_ascii_case(&installer.file_name)) {
                    return Err(JobError::Invalid(
                        "installer file name does not match application definition",
                    ));
                }
                let mut arguments = installer.arguments.clone();
                arguments.extend(request.argument_overrides.clone());
                Ok(ResolvedLaunch {
                    source,
                    executable: ResolvedExecutable {
                        mode: ExecutableMode::ImmutableArtifact,
                        sha256: installer.sha256.clone(),
                    },
                    arguments,
                    environment: request.environment_overrides.clone(),
                })
            }
            JobKind::Launch | JobKind::CompatibilityTest | JobKind::AdaptationTrial => {
                let launcher = match request.launcher_id.as_deref() {
                    Some(id) => application.launchers.iter().find(|launcher| launcher.id == id),
                    None => application.launchers.first(),
                }
                .ok_or(JobError::NotFound("launcher"))?;
                let source = self.registry.launcher_path(application, launcher);
                let mut arguments = launcher.arguments.clone();
                arguments.extend(request.argument_overrides.clone());
                let mut environment = launcher.environment.clone();
                environment.extend(request.environment_overrides.clone());
                Ok(ResolvedLaunch {
                    source,
                    executable: ResolvedExecutable {
                        mode: ExecutableMode::BottleInPlace,
                        sha256: None,
                    },
                    arguments,
                    environment,
                })
            }
        }
    }

    fn lock_active(&self) -> Result<MutexGuard<'_, HashMap<String, ActiveJob>>, JobError> {
        self.active
            .lock()
            .map_err(|_| JobError::Conflict("job registry lock is poisoned"))
    }
}

impl Drop for JobManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ResolvedExecutable {
    mode: ExecutableMode,
    sha256: Option<String>,
}

struct ResolvedLaunch {
    source: PathBuf,
    executable: ResolvedExecutable,
    arguments: Vec<String>,
    environment: BTreeMap<String, String>,
}

fn apply_polled_events(
    record: &mut JobRecord,
    cancel_requested: bool,
    events: &[RuntimeEvent],
    stream_exhausted: bool,
) {
    for event in events {
        match event.kind {
            RuntimeEventKind::Exited => {
                record.status = if record.error.is_some() {
                    JobStatus::Failed
                } else if cancel_requested {
                    JobStatus::Cancelled
                } else if event.exit.as_ref().is_some_and(|exit| exit.success) {
                    JobStatus::Succeeded
                } else {
                    record.error = Some("process exited unsuccessfully".into());
                    JobStatus::Failed
                };
            }
            RuntimeEventKind::Failed => {
                record
                    .error
                    .get_or_insert_with(|| event.message.clone().unwrap_or_else(|| "runtime failed".into()));
            }
            RuntimeEventKind::TimedOut => {
                record.error.get_or_insert_with(|| "maximum runtime exceeded".into());
            }
            RuntimeEventKind::Started
            | RuntimeEventKind::Output
            | RuntimeEventKind::TerminateRequested
            | RuntimeEventKind::GracePeriodExpired
            | RuntimeEventKind::WineServerStopRequested => {}
        }
    }
    record.events.extend_from_slice(events);
    if stream_exhausted && !record.status.is_terminal() {
        record.status = JobStatus::Failed;
        record
            .error
            .get_or_insert_with(|| "runtime event stream ended before the process exit".into());
    }
}

fn map_architecture(architecture: PeArchitecture) -> Result<CpuArchitecture, JobError> {
    match architecture {
        PeArchitecture::X86 => Ok(CpuArchitecture::I386),
        PeArchitecture::X86_64 => Ok(CpuArchitecture::X86_64),
        PeArchitecture::Arm | PeArchitecture::Arm64 => Err(JobError::Invalid("ARM PE executables are unsupported")),
    }
}

fn next_job_id() -> String {
    let now = now_milliseconds();
    let counter = JOB_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("job-{now}-{counter}")
}

#[derive(Debug)]
pub enum JobError {
    Invalid(&'static str),
    NotFound(&'static str),
    Conflict(&'static str),
    Model(crate::model::ModelError),
    Registry(RegistryError),
    Inspection(String),
    Preparation(String),
    Process(String),
    Serialization(serde_json::Error),
}

impl fmt::Display for JobError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) | Self::NotFound(message) | Self::Conflict(message) => formatter.write_str(message),
            Self::Model(error) => write!(formatter, "{error}"),
            Self::Registry(error) => write!(formatter, "{error}"),
            Self::Inspection(message) => write!(formatter, "executable inspection failed: {message}"),
            Self::Preparation(message) => write!(formatter, "launch preparation failed: {message}"),
            Self::Process(message) => write!(formatter, "process supervision failed: {message}"),
            Self::Serialization(error) => write!(formatter, "job evidence serialization failed: {error}"),
        }
    }
}

impl std::error::Error for JobError {}

#[cfg(test)]
mod tests {
    use super::*;
    use compatforge_domain::ProcessExit;

    fn running_job() -> JobRecord {
        JobRecord {
            schema_version: SCHEMA_VERSION_V1.into(),
            id: "job-1".into(),
            application_id: "7zip".into(),
            kind: JobKind::Launch,
            status: JobStatus::Running,
            created_at_milliseconds: 0,
            updated_at_milliseconds: 0,
            inspection: None,
            launch_plan: None,
            events: Vec::new(),
            assessment: None,
            error: None,
        }
    }

    fn runtime_event(kind: RuntimeEventKind, sequence: u64) -> RuntimeEvent {
        RuntimeEvent {
            schema_version: SCHEMA_VERSION_V1.into(),
            request_id: "job-1".into(),
            sequence,
            elapsed_milliseconds: sequence,
            kind,
            process_id: None,
            output: None,
            exit: None,
            message: None,
        }
    }

    #[test]
    fn runtime_failure_stays_failed_after_exit_zero_or_cancellation() {
        let mut failure = runtime_event(RuntimeEventKind::Failed, 1);
        failure.message = Some("wineserver cleanup failed: Wine cleanup failed: ClientCleanup".into());
        let mut exited = runtime_event(RuntimeEventKind::Exited, 2);
        exited.exit = Some(ProcessExit {
            code: Some(0),
            success: true,
        });
        for (cancel_requested, clean_status) in [(false, JobStatus::Succeeded), (true, JobStatus::Cancelled)] {
            let mut job = running_job();
            apply_polled_events(&mut job, cancel_requested, std::slice::from_ref(&failure), false);
            assert!(!job.status.is_terminal());
            apply_polled_events(&mut job, cancel_requested, std::slice::from_ref(&exited), false);
            assert_eq!(job.status, JobStatus::Failed);
            assert_eq!(job.error, failure.message);
            assert_eq!(job.events, vec![failure.clone(), exited.clone()]);

            let mut clean_job = running_job();
            apply_polled_events(&mut clean_job, cancel_requested, std::slice::from_ref(&exited), false);
            assert_eq!(clean_job.status, clean_status);
            assert_eq!(clean_job.error, None);
        }
    }

    #[test]
    fn runtime_timeout_stays_failed_after_exit_zero() {
        let mut exceeded = runtime_event(RuntimeEventKind::TimedOut, 1);
        exceeded.message = Some("maximum runtime exceeded".into());
        let mut exited = runtime_event(RuntimeEventKind::Exited, 2);
        exited.exit = Some(ProcessExit {
            code: Some(0),
            success: true,
        });
        let mut job = running_job();
        apply_polled_events(&mut job, false, &[exceeded, exited], false);
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.error.as_deref(), Some("maximum runtime exceeded"));
    }

    #[test]
    fn exhausted_stream_without_exit_fails_with_the_first_diagnostic() {
        let mut failure = runtime_event(RuntimeEventKind::Failed, 1);
        failure.message = Some("process wait failed".into());
        let mut job = running_job();
        apply_polled_events(&mut job, false, std::slice::from_ref(&failure), true);
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.error, failure.message);

        let mut job = running_job();
        apply_polled_events(&mut job, false, &[], true);
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(
            job.error.as_deref(),
            Some("runtime event stream ended before the process exit")
        );
    }
}
