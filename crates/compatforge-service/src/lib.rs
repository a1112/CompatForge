//! Persistent application, Bottle, settings and automation job service.

#![forbid(unsafe_code)]

mod jobs;
mod model;
mod registry;

use jobs::{JobError, JobManager};
use model::{ApplicationPayload, ArchivePayload, AssessmentPayload, IdPayload, PollPayload};
use registry::{Registry, RegistryError};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use model::{
    ApplicationDefinition, ApplicationRecord, ApplicationStatus, ApplicationSummary, AssessmentCheck,
    AssessmentOutcome, BottleArchive, BottleStatus, BottleSummary, CheckOutcome, CompatibilityRating,
    GuestArchitecture, InstallerDefinition, JobAssessment, JobKind, JobPollResult, JobRecord, JobRequest, JobStatus,
    LauncherDefinition, ModelError, ServiceConfig, ServiceRequest, ServiceResponse, ServiceSettings, WindowsVersion,
};

use compatforge_domain::{CoreConfig, LaunchPlan, LaunchRequest, SCHEMA_VERSION_V1};
use compatforge_inspect::{inspect_path, InspectionError, PeInspectionReport};
use compatforge_orchestrator::{PlanError, PolicyEngine};

/// Inspect a file selected by the local caller using the process's filesystem permissions.
pub fn inspect_executable(path: &Path) -> Result<PeInspectionReport, ServiceError> {
    inspect_path(path).map_err(|error| {
        let io_kind = match &error {
            InspectionError::Filesystem { source, .. } | InspectionError::FileHandle { source, .. } => {
                Some(source.kind())
            }
            _ => None,
        };
        ServiceError::Inspection { error, io_kind }
    })
}

/// Compute the same policy decision as the CLI, without preparing or running the executable.
pub fn compile_launch_plan(config: &CoreConfig, request: &LaunchRequest) -> Result<LaunchPlan, ServiceError> {
    PolicyEngine::compile(config, request).map_err(ServiceError::Planning)
}

pub struct AutomationService {
    registry: Arc<Registry>,
    core_config: Arc<CoreConfig>,
    jobs: JobManager,
}

impl AutomationService {
    pub fn new(core_config: CoreConfig, service_config: ServiceConfig) -> Result<Self, ServiceError> {
        core_config
            .validate()
            .map_err(|error| ServiceError::Invalid(error.to_string()))?;
        service_config.validate().map_err(ServiceError::Model)?;
        let registry = Arc::new(
            Registry::new(
                PathBuf::from(service_config.service_root),
                PathBuf::from(&core_config.storage_root),
            )
            .map_err(ServiceError::Registry)?,
        );
        registry.recover_interrupted_jobs().map_err(ServiceError::Registry)?;
        let core_config = Arc::new(core_config);
        let jobs = JobManager::new(Arc::clone(&registry), Arc::clone(&core_config));
        Ok(Self {
            registry,
            core_config,
            jobs,
        })
    }

    pub fn seed_default_applications(&self) -> Result<(), ServiceError> {
        self.registry.seed_defaults().map_err(ServiceError::Registry)
    }

    pub fn list_applications(&self) -> Result<Vec<ApplicationSummary>, ServiceError> {
        let jobs = self.registry.list_jobs().map_err(ServiceError::Registry)?;
        self.registry
            .application_summaries(&jobs)
            .map_err(ServiceError::Registry)
    }

    pub fn get_application(&self, id: &str) -> Result<ApplicationRecord, ServiceError> {
        self.registry.get_application(id).map_err(ServiceError::Registry)
    }

    pub fn upsert_application(&self, application: ApplicationDefinition) -> Result<ApplicationRecord, ServiceError> {
        self.registry
            .upsert_application(application)
            .map_err(ServiceError::Registry)
    }

    pub fn remove_application(&self, id: &str) -> Result<ApplicationRecord, ServiceError> {
        self.registry.remove_application(id).map_err(ServiceError::Registry)
    }

    pub fn get_settings(&self) -> Result<ServiceSettings, ServiceError> {
        self.registry.read_settings().map_err(ServiceError::Registry)
    }

    pub fn update_settings(&self, settings: &ServiceSettings) -> Result<ServiceSettings, ServiceError> {
        self.registry.write_settings(settings).map_err(ServiceError::Registry)
    }

    pub fn list_bottles(&self) -> Result<Vec<BottleSummary>, ServiceError> {
        self.registry.list_bottles().map_err(ServiceError::Registry)
    }

    pub fn get_bottle(&self, id: &str) -> Result<BottleSummary, ServiceError> {
        self.registry.get_bottle(id).map_err(ServiceError::Registry)
    }

    pub fn create_bottle(&self, id: &str) -> Result<BottleSummary, ServiceError> {
        self.registry.create_bottle(id).map_err(ServiceError::Registry)
    }

    pub fn archive_bottle(&self, id: &str) -> Result<BottleArchive, ServiceError> {
        let bound_applications: Vec<String> = self
            .registry
            .list_application_records()
            .map_err(ServiceError::Registry)?
            .into_iter()
            .filter(|record| record.application.bottle_id == id)
            .map(|record| record.application.id)
            .collect();
        if self
            .registry
            .list_jobs()
            .map_err(ServiceError::Registry)?
            .iter()
            .any(|job| !job.status.is_terminal() && bound_applications.contains(&job.application_id))
        {
            return Err(ServiceError::Conflict("bottle has an active job"));
        }
        self.registry.archive_bottle(id).map_err(ServiceError::Registry)
    }

    pub fn list_bottle_archives(&self) -> Result<Vec<BottleArchive>, ServiceError> {
        self.registry.list_archives().map_err(ServiceError::Registry)
    }

    pub fn restore_bottle(&self, archive_id: &str) -> Result<BottleSummary, ServiceError> {
        self.registry.restore_bottle(archive_id).map_err(ServiceError::Registry)
    }

    pub fn submit_job(&self, request: JobRequest) -> Result<JobRecord, ServiceError> {
        self.jobs.submit(request).map_err(ServiceError::Job)
    }

    pub fn list_jobs(&self) -> Result<Vec<JobRecord>, ServiceError> {
        self.registry.list_jobs().map_err(ServiceError::Registry)
    }

    pub fn get_job(&self, id: &str) -> Result<JobRecord, ServiceError> {
        self.registry.read_job(id).map_err(ServiceError::Registry)
    }

    pub fn poll_job(&self, id: &str, timeout_milliseconds: u64) -> Result<JobPollResult, ServiceError> {
        self.jobs.poll(id, timeout_milliseconds).map_err(ServiceError::Job)
    }

    pub fn cancel_job(&self, id: &str) -> Result<JobRecord, ServiceError> {
        self.jobs.cancel(id).map_err(ServiceError::Job)
    }

    pub fn assess_job(&self, id: &str, assessment: JobAssessment) -> Result<JobRecord, ServiceError> {
        self.jobs.assess(id, assessment).map_err(ServiceError::Job)
    }

    /// Dispatch requests from the trusted local process that owns this service.
    pub fn call(&self, request: ServiceRequest) -> Result<ServiceResponse, ServiceError> {
        self.dispatch(request, true)
    }

    /// Dispatch packaged desktop requests under the existing WebView file-access boundary.
    pub fn call_from_desktop(&self, request: ServiceRequest) -> Result<ServiceResponse, ServiceError> {
        self.dispatch(request, false)
    }

    fn dispatch(
        &self,
        request: ServiceRequest,
        allow_host_file_inspection: bool,
    ) -> Result<ServiceResponse, ServiceError> {
        request.validate().map_err(ServiceError::Model)?;
        let result = match request.operation.as_str() {
            "executables.inspect" => {
                if !allow_host_file_inspection {
                    return Err(ServiceError::PermissionDenied(
                        "host file inspection requires a trusted local caller",
                    ));
                }
                let payload: model::ExecutableInspectionPayload = parse_payload(request.payload)?;
                to_value(inspect_executable(&payload.path)?)?
            }
            "launch.plan" => {
                let payload: LaunchRequest = parse_payload(request.payload)?;
                to_value(compile_launch_plan(&self.core_config, &payload)?)?
            }
            "applications.seed-defaults" => {
                self.seed_default_applications()?;
                json!({ "seeded": true })
            }
            "applications.list" => to_value(self.list_applications()?)?,
            "applications.get" => {
                let payload: IdPayload = parse_payload(request.payload)?;
                to_value(self.get_application(&payload.id)?)?
            }
            "applications.upsert" => {
                let payload: ApplicationPayload = parse_payload(request.payload)?;
                to_value(self.upsert_application(payload.application)?)?
            }
            "applications.remove" => {
                let payload: IdPayload = parse_payload(request.payload)?;
                to_value(self.remove_application(&payload.id)?)?
            }
            "bottles.list" => to_value(self.list_bottles()?)?,
            "bottles.get" => {
                let payload: IdPayload = parse_payload(request.payload)?;
                to_value(self.get_bottle(&payload.id)?)?
            }
            "bottles.create" => {
                let payload: IdPayload = parse_payload(request.payload)?;
                to_value(self.create_bottle(&payload.id)?)?
            }
            "bottles.archive" => {
                let payload: IdPayload = parse_payload(request.payload)?;
                to_value(self.archive_bottle(&payload.id)?)?
            }
            "bottles.archives.list" => to_value(self.list_bottle_archives()?)?,
            "bottles.restore" => {
                let payload: ArchivePayload = parse_payload(request.payload)?;
                to_value(self.restore_bottle(&payload.archive_id)?)?
            }
            "settings.get" => to_value(self.get_settings()?)?,
            "settings.update" => {
                let settings: ServiceSettings = parse_payload(request.payload)?;
                to_value(self.update_settings(&settings)?)?
            }
            "jobs.submit" => {
                let job: JobRequest = parse_payload(request.payload)?;
                to_value(self.submit_job(job)?)?
            }
            "jobs.list" => to_value(self.list_jobs()?)?,
            "jobs.get" => {
                let payload: IdPayload = parse_payload(request.payload)?;
                to_value(self.get_job(&payload.id)?)?
            }
            "jobs.poll" => {
                let payload: PollPayload = parse_payload(request.payload)?;
                to_value(self.poll_job(&payload.id, payload.timeout_milliseconds)?)?
            }
            "jobs.cancel" => {
                let payload: IdPayload = parse_payload(request.payload)?;
                to_value(self.cancel_job(&payload.id)?)?
            }
            "jobs.assess" => {
                let payload: AssessmentPayload = parse_payload(request.payload)?;
                to_value(self.assess_job(&payload.id, payload.assessment)?)?
            }
            _ => return Err(ServiceError::NotFound("service operation")),
        };
        Ok(ServiceResponse {
            schema_version: SCHEMA_VERSION_V1.into(),
            request_id: request.request_id,
            operation: request.operation,
            result,
        })
    }
}

fn parse_payload<T: DeserializeOwned>(payload: Value) -> Result<T, ServiceError> {
    serde_json::from_value(payload).map_err(ServiceError::Json)
}

fn to_value<T: Serialize>(value: T) -> Result<Value, ServiceError> {
    serde_json::to_value(value).map_err(ServiceError::Json)
}

#[derive(Debug)]
pub enum ServiceError {
    Invalid(String),
    NotFound(&'static str),
    PermissionDenied(&'static str),
    Conflict(&'static str),
    Model(ModelError),
    Registry(RegistryError),
    Job(JobError),
    Json(serde_json::Error),
    Inspection {
        error: InspectionError,
        io_kind: Option<ErrorKind>,
    },
    Planning(PlanError),
}

impl ServiceError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) | Self::Model(_) | Self::Json(_) => "invalid-request",
            Self::PermissionDenied(_) => "permission-denied",
            Self::NotFound(_) | Self::Registry(RegistryError::NotFound(_)) | Self::Job(JobError::NotFound(_)) => {
                "not-found"
            }
            Self::Conflict(_) | Self::Registry(RegistryError::Conflict(_)) | Self::Job(JobError::Conflict(_)) => {
                "conflict"
            }
            Self::Inspection { error, io_kind } => match (error, io_kind) {
                (_, Some(ErrorKind::PermissionDenied)) => "permission-denied",
                (_, Some(ErrorKind::NotFound)) => "not-found",
                (InspectionError::RelativePath(_), _) | (_, Some(ErrorKind::InvalidInput)) => "invalid-request",
                (InspectionError::ChangedDuringRead, _) => "conflict",
                (_, None) => "invalid-executable",
                _ => "service-failed",
            },
            Self::Planning(error) => match error {
                PlanError::InvalidConfig(_) | PlanError::InvalidRequest(_) | PlanError::InvalidHostPath(_) => {
                    "invalid-request"
                }
                PlanError::NoCompatibleRuntime
                | PlanError::MissingRuntimeBinding(_)
                | PlanError::NoCompatibleTranslator
                | PlanError::NoCompatibleGraphicsBackend
                | PlanError::MissingRequiredCapability(_) => "provider-unavailable",
                _ => "service-failed",
            },
            Self::Registry(_) | Self::Job(_) => "service-failed",
        }
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => formatter.write_str(message),
            Self::NotFound(message) => write!(formatter, "{message} not found"),
            Self::PermissionDenied(message) | Self::Conflict(message) => formatter.write_str(message),
            Self::Model(error) => write!(formatter, "{error}"),
            Self::Registry(error) => write!(formatter, "{error}"),
            Self::Job(error) => write!(formatter, "{error}"),
            Self::Json(error) => write!(formatter, "invalid service payload: {error}"),
            Self::Inspection { error, .. } => error.fmt(formatter),
            Self::Planning(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ServiceError {}

#[cfg(test)]
mod tests {
    use super::*;
    use compatforge_domain::CoreConfig;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn service() -> AutomationService {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("compatforge-service-dispatch-{}-{id}", std::process::id()));
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/context-config.linux-arm64.json");
        let mut config: CoreConfig = serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        config.storage_root = root.join("storage").to_string_lossy().into_owned();
        AutomationService::new(
            config,
            ServiceConfig {
                schema_version: SCHEMA_VERSION_V1.into(),
                service_root: root.join("service").to_string_lossy().into_owned(),
            },
        )
        .unwrap()
    }

    #[test]
    fn desktop_uses_the_same_plan_but_cannot_inspect_an_arbitrary_host_file() {
        let service = service();
        let executable = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/hello-x86_64.exe");
        let inspection = ServiceRequest {
            schema_version: SCHEMA_VERSION_V1.into(),
            request_id: "inspection".into(),
            operation: "executables.inspect".into(),
            payload: json!({ "path": executable }),
        };
        assert_eq!(
            service.call_from_desktop(inspection.clone()).unwrap_err().code(),
            "permission-denied"
        );
        let local = service.call(inspection).unwrap();
        assert_eq!(
            local.result,
            serde_json::to_value(inspect_executable(&executable).unwrap()).unwrap()
        );

        let mut plan: LaunchRequest =
            serde_json::from_str(include_str!("../../../examples/launch-request.json")).unwrap();
        plan.executable.path = executable.to_string_lossy().into_owned();
        let request = ServiceRequest {
            schema_version: SCHEMA_VERSION_V1.into(),
            request_id: "plan".into(),
            operation: "launch.plan".into(),
            payload: serde_json::to_value(&plan).unwrap(),
        };
        let desktop = service.call_from_desktop(request.clone()).unwrap();
        assert_eq!(desktop, service.call(request).unwrap());
        assert_eq!(
            desktop.result,
            serde_json::to_value(compile_launch_plan(&service.core_config, &plan).unwrap()).unwrap()
        );
        assert!(service.list_jobs().unwrap().is_empty());
        assert!(!Path::new(&service.core_config.storage_root)
            .join("guest-artifacts")
            .exists());
    }

    #[test]
    fn generic_dispatcher_covers_applications_settings_and_bottles() {
        let service = service();
        service
            .call(ServiceRequest {
                schema_version: SCHEMA_VERSION_V1.into(),
                request_id: "request-01".into(),
                operation: "applications.seed-defaults".into(),
                payload: json!({}),
            })
            .unwrap();
        let response = service
            .call(ServiceRequest {
                schema_version: SCHEMA_VERSION_V1.into(),
                request_id: "request-02".into(),
                operation: "applications.list".into(),
                payload: json!({}),
            })
            .unwrap();
        assert_eq!(response.result.as_array().unwrap().len(), 3);
        let bottle = service
            .call(ServiceRequest {
                schema_version: SCHEMA_VERSION_V1.into(),
                request_id: "request-03".into(),
                operation: "bottles.create".into(),
                payload: json!({ "id": "custom-bottle" }),
            })
            .unwrap();
        assert_eq!(bottle.result["id"], "custom-bottle");
    }
}
