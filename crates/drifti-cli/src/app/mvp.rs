// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Default production wiring for MVP commands.

use std::fs;
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

use drifti_core::contract::{
    parse_contract, resolve_comparable_capabilities, AcceptedContract, ContractProposal,
};
use drifti_core::diff::diff;
use drifti_core::policy::{Coverage, RuleEffect};
use drifti_core::presentation::{classify_presentation, PresentationThresholds};
use drifti_core::resource::FilesystemRoots;
use drifti_observer::{
    select_backend, BackendProbe, BackendSelection, CommandSpec, CursorError, EventSink,
    ExecutionId as ObserverExecutionId, ObservationCoverage, ObservationFailureReason,
    ObserverBackend, ObserverError, SelectionOutcome,
};
use drifti_observer_portable::PortableObserver;
use drifti_store::{CoverageStatus, Store, STATE_DIR};

use super::generate::proposal_document;
use super::preflight::{
    collect_doctor_diagnostics, evaluate_doctor_selection, host_backend_probe, DoctorDiagnostics,
};
#[cfg(target_os = "linux")]
use super::preflight::{ensure_observer_preflight, ObservationRunOptions};
use super::store_learning::learning_input_from_store;
use super::{AppError, ApplicationServices, CommandContext, ProcessOutcome, RunOptions};
use crate::result::{
    AgentIntegrationResult, CommandResult, DiffResult, DoctorResult, DriftFindingView,
    GenerateResult, InitResult, LearnResult, ProfileCapabilityView, ResultStatus,
    RunEvidenceSummary, RunExitStatus, RunResult,
};

const CONTRACT_FILE: &str = "drifti.yaml";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MvpApplicationServices;

impl MvpApplicationServices {
    /// Runs `doctor` using an injected [`BackendProbe`] for deterministic tests.
    pub fn doctor_with_probe(
        &self,
        ctx: &CommandContext,
        backend: BackendSelection,
        probe: &dyn BackendProbe,
    ) -> Result<CommandResult, AppError> {
        let diagnostics = evaluate_doctor_selection(backend, probe, Vec::new());
        build_doctor_result(ctx, diagnostics)
    }
}

impl ApplicationServices for MvpApplicationServices {
    fn init(&self, ctx: &CommandContext) -> Result<CommandResult, AppError> {
        let store = Store::open(&ctx.cwd).map_err(store_error)?;
        let state_dir = ctx.cwd.join(STATE_DIR);
        Ok(CommandResult::Init(InitResult {
            status: ResultStatus::Ok,
            state_dir: state_dir.display().to_string(),
            contract_present: contract_path(&ctx.cwd).is_file(),
            store_path: Some(store.path().display().to_string()),
        }))
    }

    fn run(
        &self,
        ctx: &CommandContext,
        options: RunOptions,
        command: &[String],
    ) -> Result<ProcessOutcome, AppError> {
        if let Some(dest) = options.report_html.as_deref() {
            crate::report::preflight_report_destination(&ctx.cwd, dest)
                .map_err(report_export_error)?;
        }
        let probe = host_backend_probe();
        let mut outcome = run_with_probe(ctx, options.backend, &probe, command)?;
        if let Some(dest) = options.report_html.as_deref() {
            if let CommandResult::Run(ref mut run_result) = outcome.result {
                let sanitized = crate::report::SanitizedRunReport::from_run_result(run_result);
                let exported = crate::report::export_html_report(&ctx.cwd, dest, &sanitized)
                    .map_err(report_export_error)?;
                run_result.report_html_path = Some(exported.display().to_string());
            }
        }
        Ok(outcome)
    }

    fn observe(
        &self,
        ctx: &CommandContext,
        command: &[String],
    ) -> Result<ProcessOutcome, AppError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ctx, command);
            Err(AppError::User {
                message: "observation requires Linux".to_owned(),
            })
        }
        #[cfg(target_os = "linux")]
        {
            observe_linux(ctx, command, ObservationRunOptions::default())
        }
    }

    fn learn(&self, ctx: &CommandContext) -> Result<CommandResult, AppError> {
        let store = Store::open(&ctx.cwd).map_err(store_error)?;
        let roots = workspace_roots(&ctx.cwd)?;
        let input = learning_input_from_store(&store, &roots)?;
        let aggregated = input.aggregate();
        let profile = input.baseline_profile();
        let total_runs = aggregated.total_eligible_runs();
        let entries: Vec<ProfileCapabilityView> = profile
            .capabilities()
            .map(|capability| {
                let stats = aggregated.statistics(&capability).expect("stats");
                let label =
                    classify_presentation(stats, total_runs, PresentationThresholds::default())
                        .as_str()
                        .to_owned();
                ProfileCapabilityView { capability, label }
            })
            .collect();
        Ok(CommandResult::Learn(LearnResult {
            status: ResultStatus::Ok,
            executions_considered: usize::try_from(total_runs).unwrap_or(usize::MAX),
            capability_count: entries.len(),
            profile: entries,
        }))
    }

    fn generate(&self, ctx: &CommandContext, write: bool) -> Result<CommandResult, AppError> {
        let store = Store::open(&ctx.cwd).map_err(store_error)?;
        let roots = workspace_roots(&ctx.cwd)?;
        let input = learning_input_from_store(&store, &roots)?;
        let profile = input.baseline_profile();
        let document = proposal_document(&profile)?;
        let proposal = ContractProposal::generated(document);
        let yaml_preview = proposal.yaml();
        let mut wrote_contract = false;
        if write {
            let request = proposal.write_request();
            fs::write(contract_path(&ctx.cwd), request.yaml()).map_err(|error| {
                AppError::Internal {
                    message: format!("write drifti.yaml: {error}"),
                }
            })?;
            wrote_contract = true;
        }
        Ok(CommandResult::Generate(GenerateResult {
            status: ResultStatus::Ok,
            proposal: true,
            yaml_preview: if write { None } else { Some(yaml_preview) },
            wrote_contract,
        }))
    }

    fn verify(&self, ctx: &CommandContext, command: &[String]) -> Result<ProcessOutcome, AppError> {
        let contract_path = contract_path(&ctx.cwd);
        if !contract_path.is_file() {
            return Err(AppError::User {
                message: "drifti.yaml is required for verify".to_owned(),
            });
        }
        let yaml = fs::read_to_string(&contract_path).map_err(|error| AppError::Internal {
            message: format!("read drifti.yaml: {error}"),
        })?;
        let document = parse_contract(&yaml).map_err(|error| AppError::InvalidContract {
            message: format!("drifti.yaml is not a valid capability contract: {error}"),
        })?;
        let contract = AcceptedContract::loaded(document);
        let contract_version = contract.document().version().get().to_string();
        let policy = contract
            .compile()
            .map_err(|error| AppError::InvalidContract {
                message: format!("drifti.yaml does not compile: {error}"),
            })?;

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (command, policy, contract_version);
            Err(AppError::User {
                message: "observation requires Linux".to_owned(),
            })
        }

        #[cfg(target_os = "linux")]
        {
            verify_linux(ctx, command, policy, contract_version)
        }
    }

    fn diff(&self, ctx: &CommandContext) -> Result<CommandResult, AppError> {
        let contract_path = contract_path(&ctx.cwd);
        if !contract_path.is_file() {
            return Err(AppError::User {
                message: "drifti.yaml is required for diff".to_owned(),
            });
        }
        let yaml = fs::read_to_string(&contract_path).map_err(|error| AppError::Internal {
            message: format!("read drifti.yaml: {error}"),
        })?;
        let document = parse_contract(&yaml).map_err(|error| AppError::InvalidContract {
            message: format!("drifti.yaml is not a valid capability contract: {error}"),
        })?;
        let contract = AcceptedContract::loaded(document);
        let (reference, _) =
            resolve_comparable_capabilities(contract.document(), RuleEffect::Allow);
        let store = Store::open(&ctx.cwd).map_err(store_error)?;
        let roots = workspace_roots(&ctx.cwd)?;
        let input = learning_input_from_store(&store, &roots)?;
        let current = input.baseline_profile();
        let drift = diff(reference, current.capabilities());
        let findings = drift
            .findings()
            .map(|result| {
                result
                    .findings()
                    .iter()
                    .map(|finding| DriftFindingView {
                        kind: finding.kind().as_str().to_owned(),
                        reference: finding.reference().cloned(),
                        current: finding.current().cloned(),
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Ok(CommandResult::Diff(DiffResult {
            status: ResultStatus::Ok,
            contract_present: true,
            findings,
        }))
    }

    fn doctor(
        &self,
        ctx: &CommandContext,
        backend: BackendSelection,
    ) -> Result<CommandResult, AppError> {
        let diagnostics = collect_doctor_diagnostics(backend);
        build_doctor_result(ctx, diagnostics)
    }

    fn claude_code(
        &self,
        ctx: &CommandContext,
        action: crate::cli::ClaudeCodeAction,
    ) -> Result<CommandResult, AppError> {
        use crate::cli::ClaudeCodeAction;
        use crate::integrations::claude_code::CLAUDE_CODE_SPEC;
        let result = match action {
            ClaudeCodeAction::Status {
                binary,
                settings_path,
            } => run_integration_status(&CLAUDE_CODE_SPEC, ctx, &binary, settings_path.as_deref())?,
            ClaudeCodeAction::Setup {
                yes,
                binary,
                settings_path,
            } => run_integration_setup(
                &CLAUDE_CODE_SPEC,
                ctx,
                yes,
                &binary,
                settings_path.as_deref(),
            )?,
            ClaudeCodeAction::Uninstall { yes, settings_path } => {
                run_integration_uninstall(&CLAUDE_CODE_SPEC, ctx, yes, settings_path.as_deref())?
            }
            ClaudeCodeAction::HookIngest => run_integration_hook_ingest(&CLAUDE_CODE_SPEC, ctx)?,
        };
        Ok(CommandResult::ClaudeCode(result))
    }

    fn codex(
        &self,
        ctx: &CommandContext,
        action: crate::cli::CodexAction,
    ) -> Result<CommandResult, AppError> {
        use crate::cli::CodexAction;
        use crate::integrations::codex::CODEX_SPEC;
        let result = match action {
            CodexAction::Status {
                binary,
                settings_path,
            } => run_integration_status(&CODEX_SPEC, ctx, &binary, settings_path.as_deref())?,
            CodexAction::Setup {
                yes,
                binary,
                settings_path,
            } => run_integration_setup(&CODEX_SPEC, ctx, yes, &binary, settings_path.as_deref())?,
            CodexAction::Uninstall { yes, settings_path } => {
                run_integration_uninstall(&CODEX_SPEC, ctx, yes, settings_path.as_deref())?
            }
            CodexAction::HookIngest => run_integration_hook_ingest(&CODEX_SPEC, ctx)?,
        };
        Ok(CommandResult::Codex(result))
    }
}

fn run_integration_status(
    spec: &crate::integrations::hooks::AgentIntegrationSpec,
    ctx: &CommandContext,
    binary: &str,
    settings_path: Option<&Path>,
) -> Result<AgentIntegrationResult, AppError> {
    use crate::integrations::hooks::{plan_setup_for, probe_binary, resolve_settings_path_for};

    let version_status = probe_binary(spec, binary);
    let warning = version_status.warning_for(spec);
    let target = resolve_settings_path_for(spec, &ctx.cwd, settings_path);
    let existing = read_optional_file(&ctx.cwd, &target)?;
    let plan = plan_setup_for(spec, existing.as_deref()).map_err(integration_error)?;
    Ok(AgentIntegrationResult {
        status: if version_status.is_supported() {
            ResultStatus::Ok
        } else {
            ResultStatus::NotReady
        },
        action: "status".to_owned(),
        pinned_version_range: spec.pinned_version_range.to_owned(),
        version_status: Some(version_status),
        warning,
        settings_path: Some(target.display().to_string()),
        consent_required: false,
        wrote_config: false,
        changed: plan.changed,
        preserved_hook_count: plan.preserved_hook_count,
        preview_json: None,
        ingested: None,
    })
}

fn run_integration_setup(
    spec: &crate::integrations::hooks::AgentIntegrationSpec,
    ctx: &CommandContext,
    yes: bool,
    binary: &str,
    settings_path: Option<&Path>,
) -> Result<AgentIntegrationResult, AppError> {
    use crate::integrations::hooks::{
        apply_plan_within, plan_setup_for, probe_binary, resolve_settings_path_for,
    };

    let version_status = probe_binary(spec, binary);
    let warning = version_status.warning_for(spec);
    let target = resolve_settings_path_for(spec, &ctx.cwd, settings_path);
    let existing = read_optional_file(&ctx.cwd, &target)?;
    let plan = plan_setup_for(spec, existing.as_deref()).map_err(integration_error)?;
    let wrote_config =
        apply_plan_within(Some(&ctx.cwd), &target, &plan, yes).map_err(integration_error)?;
    Ok(AgentIntegrationResult {
        status: ResultStatus::Ok,
        action: "setup".to_owned(),
        pinned_version_range: spec.pinned_version_range.to_owned(),
        version_status: Some(version_status),
        warning,
        settings_path: Some(target.display().to_string()),
        consent_required: !yes && plan.changed,
        wrote_config,
        changed: plan.changed,
        preserved_hook_count: plan.preserved_hook_count,
        preview_json: Some(plan.preview_json),
        ingested: None,
    })
}

fn run_integration_uninstall(
    spec: &crate::integrations::hooks::AgentIntegrationSpec,
    ctx: &CommandContext,
    yes: bool,
    settings_path: Option<&Path>,
) -> Result<AgentIntegrationResult, AppError> {
    use crate::integrations::hooks::{
        apply_plan_within, plan_uninstall_for, resolve_settings_path_for,
    };

    let target = resolve_settings_path_for(spec, &ctx.cwd, settings_path);
    let existing = read_optional_file(&ctx.cwd, &target)?;
    let plan = plan_uninstall_for(spec, existing.as_deref()).map_err(integration_error)?;
    let wrote_config =
        apply_plan_within(Some(&ctx.cwd), &target, &plan, yes).map_err(integration_error)?;
    Ok(AgentIntegrationResult {
        status: ResultStatus::Ok,
        action: "uninstall".to_owned(),
        pinned_version_range: spec.pinned_version_range.to_owned(),
        version_status: None,
        warning: None,
        settings_path: Some(target.display().to_string()),
        consent_required: !yes && plan.changed,
        wrote_config,
        changed: plan.changed,
        preserved_hook_count: plan.preserved_hook_count,
        preview_json: Some(plan.preview_json),
        ingested: None,
    })
}

fn run_integration_hook_ingest(
    spec: &crate::integrations::hooks::AgentIntegrationSpec,
    ctx: &CommandContext,
) -> Result<AgentIntegrationResult, AppError> {
    use crate::integrations::hooks::{
        ingest_hook_payload_for, IngestOutcome, MAX_HOOK_INPUT_BYTES,
    };

    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_HOOK_INPUT_BYTES + 1).unwrap_or(u64::MAX);
    std::io::stdin()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|error| AppError::Internal {
            message: format!("read hook stdin: {error}"),
        })?;
    let outcome = ingest_hook_payload_for(spec, &ctx.cwd, &buf).map_err(integration_error)?;
    Ok(AgentIntegrationResult {
        status: ResultStatus::Ok,
        action: "hook-ingest".to_owned(),
        pinned_version_range: spec.pinned_version_range.to_owned(),
        version_status: None,
        warning: None,
        settings_path: None,
        consent_required: false,
        wrote_config: false,
        changed: matches!(outcome, IngestOutcome::Recorded { .. }),
        preserved_hook_count: 0,
        preview_json: None,
        ingested: Some(outcome),
    })
}

fn read_optional_file(base: &Path, path: &Path) -> Result<Option<String>, AppError> {
    use crate::integrations::hooks::{reject_symlink_within, MAX_SETTINGS_BYTES};
    reject_symlink_within(Some(base), path).map_err(integration_error)?;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(AppError::Internal {
                message: format!(
                    "read {}: {error}",
                    crate::render::text::sanitize_terminal_text(&path.display().to_string())
                ),
            });
        }
    };
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_SETTINGS_BYTES + 1).unwrap_or(u64::MAX);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|error| AppError::Internal {
            message: format!("read settings: {error}"),
        })?;
    if buf.len() > MAX_SETTINGS_BYTES {
        return Err(AppError::User {
            message: format!("settings file exceeds {MAX_SETTINGS_BYTES} bytes"),
        });
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|error| AppError::User {
            message: format!("settings file is not valid UTF-8: {error}"),
        })
}

fn report_export_error(error: crate::report::ReportExportError) -> AppError {
    use crate::report::ReportExportError;
    match error {
        ReportExportError::Io(_) => AppError::Internal {
            message: error.to_string(),
        },
        _ => AppError::User {
            message: error.to_string(),
        },
    }
}

fn integration_error(error: crate::integrations::hooks::IntegrationError) -> AppError {
    use crate::integrations::hooks::IntegrationError;
    match error {
        IntegrationError::Io(_) => AppError::Internal {
            message: error.to_string(),
        },
        _ => AppError::User {
            message: error.to_string(),
        },
    }
}

fn build_doctor_result(
    ctx: &CommandContext,
    diagnostics: DoctorDiagnostics,
) -> Result<CommandResult, AppError> {
    let store_open = Store::open(&ctx.cwd).is_ok();
    let contract_present = contract_path(&ctx.cwd).is_file();
    let contract_valid = if contract_present {
        let yaml =
            fs::read_to_string(contract_path(&ctx.cwd)).map_err(|error| AppError::Internal {
                message: format!("read drifti.yaml: {error}"),
            })?;
        Some(parse_contract(&yaml).is_ok())
    } else {
        None
    };
    let ready = diagnostics.observer_ready && store_open && contract_valid.unwrap_or(true);
    Ok(CommandResult::Doctor(DoctorResult {
        status: if ready {
            ResultStatus::Ok
        } else {
            ResultStatus::NotReady
        },
        ready,
        store_open,
        contract_present,
        contract_valid,
        requested_backend: diagnostics.requested_backend,
        selected_backend: diagnostics.selected_backend,
        fallback_reason: diagnostics.fallback_reason,
        findings: diagnostics.findings,
    }))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::num::NonZeroUsize;
    use std::thread;

    use drifti_core::adapters::exercised_capabilities_from_events;
    use drifti_core::observation::{
        ObservedResource as CoreResource, Operation as CoreOperation, Outcome as CoreOutcome,
    };
    use drifti_core::policy::CompiledPolicy;
    use drifti_observer::{
        CommandSpec, CursorError, ExecutionId as ObserverExecutionId,
        ObservedResource as ObserverResource, Observer, Operation as ObserverOperation,
    };
    use drifti_observer_linux::LinuxObserver;
    use drifti_store::{
        bounded_event_channel, CommandMetadata, CoverageStatus, EventBatchWriter, ExecutionId,
        FinishExecution, Store,
    };

    use super::*;
    use crate::app::verify::{apply_coverage_guard, dedupe_capabilities, evaluate_exercised};
    use crate::result::{CommandResult, ObserveResult, VerifyEvaluationView, VerifyResult};

    pub(super) fn observe_linux(
        ctx: &CommandContext,
        command: &[String],
        options: ObservationRunOptions,
    ) -> Result<ProcessOutcome, AppError> {
        ensure_observer_preflight()?;
        let mut store = Store::open(&ctx.cwd).map_err(store_error)?;
        let program = command.first().ok_or_else(|| AppError::User {
            message: "observe requires a command after `--`".to_owned(),
        })?;
        let args: Vec<String> = command.iter().skip(1).cloned().collect();
        let metadata = CommandMetadata::try_new(
            program,
            u16::try_from(args.len()).map_err(|_| AppError::User {
                message: "too many arguments for observe".to_owned(),
            })?,
        )
        .map_err(store_error)?;
        let record = store
            .create_execution(Some(metadata))
            .map_err(store_error)?;
        let store_id = record.id().clone();
        let observer_id = ObserverExecutionId::from_raw(store_id.to_raw());
        let command_spec = CommandSpec::try_new(program, args, Some(ctx.cwd.display().to_string()))
            .map_err(|error| AppError::Internal {
                message: format!("command spec: {error}"),
            })?;
        let (sink, cursor) = bounded_event_channel(NonZeroUsize::new(256).expect("capacity"));
        let collector = thread::spawn(move || {
            let mut events = Vec::new();
            loop {
                match cursor.recv() {
                    Ok(event) => events.push(event),
                    Err(CursorError::Disconnected) => break,
                    Err(CursorError::Empty | CursorError::TimedOut) => {}
                }
            }
            events
        });
        let observer = LinuxObserver::new(observer_id);
        let (sink, run_result) = observer.run(command_spec, sink);
        drop(sink);
        let events = collector.join().expect("event collector");
        let writer = EventBatchWriter::with_default_limit();
        let persisted = u64::try_from(writer.write_batch(&mut store, &store_id, events).map_err(
            |error| AppError::Internal {
                message: format!("event persistence failed: {}", error.store_error()),
            },
        )?)
        .unwrap_or(u64::MAX);
        let execution = run_result.map_err(|error| AppError::Internal {
            message: format!("observation failed: {error}"),
        })?;
        let (coverage, unsupported) = map_coverage(execution.coverage());
        let child_code = execution.exit_code().and_then(child_exit_to_u8);
        let finish = FinishExecution::try_new(
            coverage,
            unsupported,
            execution.exit_code(),
            options.contract_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION")),
        )
        .map_err(|error| AppError::Internal {
            message: format!("finish metadata: {error}"),
        })?;
        store
            .finish_execution(&store_id, finish)
            .map_err(store_error)?;
        let status = if matches!(
            coverage,
            CoverageStatus::Incomplete | CoverageStatus::Unsupported
        ) && child_code == Some(0)
        {
            ResultStatus::Incomplete
        } else {
            ResultStatus::Ok
        };
        let result = CommandResult::Observe(ObserveResult {
            status,
            execution_id: store_id.as_str().to_owned(),
            coverage: coverage.as_str().to_owned(),
            child_exit: child_code,
            events_persisted: persisted,
            unsupported_domains: None,
        });
        Ok(ProcessOutcome {
            result,
            process_exit: child_code.unwrap_or(0),
        })
    }

    pub(super) fn verify_linux(
        ctx: &CommandContext,
        command: &[String],
        policy: CompiledPolicy,
        contract_version: String,
    ) -> Result<ProcessOutcome, AppError> {
        let outcome = observe_linux(
            ctx,
            command,
            ObservationRunOptions {
                contract_version: Some(contract_version),
            },
        )?;
        let CommandResult::Observe(observe) = outcome.result else {
            return Err(AppError::Internal {
                message: "verify expected observe result".to_owned(),
            });
        };
        let store = Store::open(&ctx.cwd).map_err(store_error)?;
        let history = store
            .execution_history(&ExecutionId::parse(&observe.execution_id).map_err(store_error)?)
            .map_err(store_error)?;
        let roots = workspace_roots(&ctx.cwd)?;
        let capabilities = dedupe_capabilities(exercised_capabilities_from_events(
            history.events().iter().cloned().filter_map(map_store_event),
            &roots,
        ));
        let coverage = map_policy_coverage(history.execution().coverage());
        let summary = apply_coverage_guard(
            evaluate_exercised(&policy, capabilities, coverage),
            coverage,
        );
        let evaluations = summary
            .evaluations
            .into_iter()
            .map(|(capability, evaluation)| VerifyEvaluationView {
                decision: evaluation.decision().as_str().to_owned(),
                capability: Some(capability),
            })
            .collect();
        let status = if summary.denied {
            ResultStatus::Violation
        } else if summary.indeterminate {
            ResultStatus::Incomplete
        } else {
            ResultStatus::Ok
        };
        let result = CommandResult::Verify(VerifyResult {
            status,
            coverage: observe.coverage,
            child_exit: observe.child_exit,
            evaluations,
        });
        Ok(ProcessOutcome {
            result,
            process_exit: outcome.process_exit,
        })
    }

    pub(super) fn run_linux(
        selection: SelectionOutcome,
        program: &str,
        command_spec: CommandSpec,
    ) -> Result<ProcessOutcome, AppError> {
        let started = Instant::now();
        let (sink, cursor) = EventSink::bounded(NonZeroUsize::new(256).expect("capacity"));
        let collector = thread::spawn(move || {
            let mut count: u64 = 0;
            loop {
                match cursor.recv() {
                    Ok(_) => count = count.saturating_add(1),
                    Err(CursorError::Disconnected) => break,
                    Err(CursorError::Empty | CursorError::TimedOut) => {}
                }
            }
            count
        });
        let observer = LinuxObserver::new(ObserverExecutionId::from_raw(1));
        let (sink, run_result) = observer.run(command_spec, sink);
        drop(sink);
        let events_observed = collector.join().unwrap_or(0);
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let execution = run_result.map_err(|error| map_run_observer_error(program, error))?;
        let coverage_status = execution.coverage().status();
        let (exit_status, child_exit, process_exit) = map_exit_outcome(execution.exit_code(), None);
        let mut not_observed = Vec::new();
        for domain in execution.coverage().unsupported_domains() {
            not_observed.push(format!("{} domain unsupported", domain.as_str()));
        }
        if !coverage_status.is_complete() {
            not_observed.push(
                "Linux ptrace coverage is incomplete; some kernel paths or short-lived activity may not be fully decoded."
                    .to_owned(),
            );
        }

        let result = CommandResult::Run(RunResult {
            status: coverage_to_result_status(coverage_status),
            requested_backend: selection.requested.as_str().to_owned(),
            backend: selection.selected.as_str().to_owned(),
            fallback_reason: selection.fallback_reason,
            coverage: coverage_name(coverage_status).to_owned(),
            elapsed_ms,
            exit_status,
            child_exit,
            signal: None,
            evidence: RunEvidenceSummary {
                added: Vec::new(),
                modified: Vec::new(),
                deleted: Vec::new(),
                events_observed,
                skipped_files: 0,
                truncated: false,
            },
            not_observed,
            report_html_path: None,
        });
        Ok(ProcessOutcome {
            result,
            process_exit,
        })
    }

    fn map_store_event(
        event: drifti_observer::ObservedEvent,
    ) -> Option<drifti_core::observation::ObservedEvent> {
        let operation = match event.operation() {
            ObserverOperation::FilesystemRead => CoreOperation::FilesystemRead,
            ObserverOperation::FilesystemWrite => CoreOperation::FilesystemWrite,
            ObserverOperation::FilesystemMetadata => CoreOperation::FilesystemMetadata,
            ObserverOperation::ProcessExecute => CoreOperation::ProcessExecute,
            ObserverOperation::NetworkConnect => CoreOperation::NetworkConnect,
            ObserverOperation::NetworkListen => CoreOperation::NetworkListen,
        };
        let resource = match event.resource() {
            ObserverResource::File { path } => CoreResource::file(path.clone()).ok()?,
            ObserverResource::Executable { identity } => {
                CoreResource::executable(identity.clone()).ok()?
            }
            ObserverResource::Network { host, port, .. } => {
                CoreResource::network(host.clone(), *port).ok()?
            }
        };
        let outcome = if event.was_exercised() {
            CoreOutcome::Success
        } else {
            CoreOutcome::Failure
        };
        Some(drifti_core::observation::ObservedEvent::new(
            operation, resource, outcome,
        ))
    }

    fn child_exit_to_u8(code: i32) -> Option<u8> {
        u8::try_from(code).ok().or_else(|| {
            if code > i32::from(u8::MAX) {
                Some(u8::MAX)
            } else {
                None
            }
        })
    }

    fn map_coverage(
        coverage: &drifti_observer::ExecutionCoverage,
    ) -> (
        CoverageStatus,
        std::collections::BTreeSet<drifti_store::CapabilityDomain>,
    ) {
        use drifti_observer::ObservationCoverage;
        let status = match coverage.status() {
            ObservationCoverage::Complete => CoverageStatus::Complete,
            ObservationCoverage::Incomplete => CoverageStatus::Incomplete,
            ObservationCoverage::Unsupported => CoverageStatus::Unsupported,
        };
        let unsupported = coverage
            .unsupported_domains()
            .iter()
            .map(|domain| match domain {
                drifti_observer::CapabilityDomain::Filesystem => {
                    drifti_store::CapabilityDomain::Filesystem
                }
                drifti_observer::CapabilityDomain::Network => {
                    drifti_store::CapabilityDomain::Network
                }
                drifti_observer::CapabilityDomain::Process => {
                    drifti_store::CapabilityDomain::Process
                }
            })
            .collect();
        (status, unsupported)
    }
}

#[cfg(target_os = "linux")]
use linux::{observe_linux, run_linux, verify_linux};

fn run_with_probe(
    ctx: &CommandContext,
    requested: BackendSelection,
    probe: &dyn BackendProbe,
    command: &[String],
) -> Result<ProcessOutcome, AppError> {
    let selection = select_backend(requested, probe).map_err(|error| AppError::User {
        message: error.to_string(),
    })?;
    let program = command.first().ok_or_else(|| AppError::User {
        message: "run requires a command after `--`".to_owned(),
    })?;
    let args: Vec<String> = command.iter().skip(1).cloned().collect();
    let command_spec = CommandSpec::try_new(program, args, Some(ctx.cwd.display().to_string()))
        .map_err(|error| AppError::User {
            message: format!("invalid command: {error}"),
        })?;

    match selection.selected {
        ObserverBackend::Portable => run_portable(ctx, selection, program, command_spec),
        ObserverBackend::Linux => {
            #[cfg(target_os = "linux")]
            {
                run_linux(selection, program, command_spec)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (program, command_spec);
                Err(AppError::User {
                    message: "linux backend is unavailable on this host".to_owned(),
                })
            }
        }
    }
}

fn run_portable(
    ctx: &CommandContext,
    selection: SelectionOutcome,
    program: &str,
    command_spec: CommandSpec,
) -> Result<ProcessOutcome, AppError> {
    let started = Instant::now();
    let (sink, cursor) = EventSink::bounded(NonZeroUsize::new(256).expect("capacity"));
    let collector = thread::spawn(move || {
        let mut count: u64 = 0;
        loop {
            match cursor.recv() {
                Ok(_) => count = count.saturating_add(1),
                Err(CursorError::Disconnected) => break,
                Err(CursorError::Empty | CursorError::TimedOut) => {}
            }
        }
        count
    });

    let observer =
        PortableObserver::new(ObserverExecutionId::from_raw(1)).with_workspace_root(&ctx.cwd);
    let (sink, run_result) = observer.run_with_report(command_spec, sink);
    drop(sink);
    let events_observed = collector.join().unwrap_or(0);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let (execution, report) = run_result.map_err(|error| map_run_observer_error(program, error))?;
    let coverage_status = execution.coverage().status();
    let (exit_status, child_exit, process_exit) = map_exit_outcome(report.exit_code, report.signal);
    let skipped_files: usize = report.skipped_counts.values().copied().sum();

    let result = CommandResult::Run(RunResult {
        status: coverage_to_result_status(coverage_status),
        requested_backend: selection.requested.as_str().to_owned(),
        backend: selection.selected.as_str().to_owned(),
        fallback_reason: selection.fallback_reason,
        coverage: coverage_name(coverage_status).to_owned(),
        elapsed_ms,
        exit_status,
        child_exit,
        signal: report.signal,
        evidence: RunEvidenceSummary {
            added: report.delta.added,
            modified: report.delta.modified,
            deleted: report.delta.deleted,
            events_observed,
            skipped_files,
            truncated: report.truncated,
        },
        not_observed: report.limitations,
        report_html_path: None,
    });
    Ok(ProcessOutcome {
        result,
        process_exit,
    })
}

fn map_run_observer_error(program: &str, error: ObserverError) -> AppError {
    let safe_program = crate::render::text::sanitize_terminal_text(program);
    match error {
        ObserverError::ObservationFailed {
            reason: ObservationFailureReason::Launch,
        } => AppError::Internal {
            message: format!("spawn error: failed to launch `{safe_program}`"),
        },
        ObserverError::ObservationFailed {
            reason: ObservationFailureReason::TraceInterrupted,
        } => AppError::Internal {
            message: format!(
                "interrupted run: observation stopped before `{safe_program}` completed"
            ),
        },
        other => AppError::Internal {
            message: format!("observation failed: {other}"),
        },
    }
}

fn map_exit_outcome(
    exit_code: Option<i32>,
    signal: Option<i32>,
) -> (RunExitStatus, Option<u8>, u8) {
    match exit_code {
        Some(code) => {
            let clamped = u8::try_from(code).unwrap_or(if code < 0 { 1 } else { u8::MAX });
            (RunExitStatus::Exited, Some(clamped), clamped)
        }
        None => {
            let interrupted_code = signal
                .and_then(|sig| u8::try_from(128i32.saturating_add(sig).min(255)).ok())
                .unwrap_or(130);
            (RunExitStatus::Interrupted, None, interrupted_code)
        }
    }
}

fn coverage_name(status: ObservationCoverage) -> &'static str {
    match status {
        ObservationCoverage::Complete => "complete",
        ObservationCoverage::Incomplete => "incomplete",
        ObservationCoverage::Unsupported => "unsupported",
    }
}

fn coverage_to_result_status(status: ObservationCoverage) -> ResultStatus {
    match status {
        ObservationCoverage::Complete => ResultStatus::Ok,
        ObservationCoverage::Incomplete | ObservationCoverage::Unsupported => {
            ResultStatus::Incomplete
        }
    }
}

fn contract_path(cwd: &Path) -> PathBuf {
    cwd.join(CONTRACT_FILE)
}

fn workspace_roots(cwd: &Path) -> Result<FilesystemRoots, AppError> {
    let temp =
        non_empty_env("TMPDIR").unwrap_or_else(|| std::env::temp_dir().display().to_string());
    let home = non_empty_env("HOME")
        .or_else(|| non_empty_env("USERPROFILE"))
        .unwrap_or_else(|| temp.clone());
    FilesystemRoots::new(
        lexical_root_path(&cwd.display().to_string()),
        lexical_root_path(&home),
        lexical_root_path(&temp),
    )
    .map_err(|error| AppError::Internal {
        message: format!("workspace roots: {error}"),
    })
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn lexical_root_path(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if let Some(unc) = rest
            .strip_prefix(r"UNC\")
            .or_else(|| rest.strip_prefix(r"unc\"))
        {
            if !unc.is_empty() {
                return format!("//{}", unc.replace('\\', "/"));
            }
            return String::new();
        }
        if is_windows_drive_absolute(rest) {
            return format!("/{}", rest.replace('\\', "/"));
        }
        return String::new();
    }
    if is_windows_drive_absolute(raw) {
        return format!("/{}", raw.replace('\\', "/"));
    }
    if raw.starts_with(r"\\") {
        return raw.replace('\\', "/");
    }
    raw.to_owned()
}

fn is_windows_drive_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn map_policy_coverage(coverage: Option<CoverageStatus>) -> Coverage {
    match coverage {
        Some(CoverageStatus::Complete) => Coverage::Complete,
        Some(CoverageStatus::Unsupported) => Coverage::Unsupported,
        Some(CoverageStatus::Incomplete) | None => Coverage::Incomplete,
    }
}

fn store_error(error: drifti_store::StoreError) -> AppError {
    AppError::Internal {
        message: format!("store error: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use drifti_core::resource::{FilesystemRoots, ResourceError};

    use super::lexical_root_path;

    #[test]
    fn lexical_root_path_normalizes_unix_and_windows_roots() {
        assert_eq!(lexical_root_path("/work/repo"), "/work/repo");
        assert_eq!(
            lexical_root_path(r"C:\Users\dev\repo"),
            "/C:/Users/dev/repo"
        );
        assert_eq!(
            lexical_root_path(r"\\?\C:\Users\dev\repo"),
            "/C:/Users/dev/repo"
        );
        assert_eq!(
            lexical_root_path(r"\\server\share\repo"),
            "//server/share/repo"
        );
        assert_eq!(
            lexical_root_path(r"\\?\UNC\server\share\repo"),
            "//server/share/repo"
        );
        let unc = FilesystemRoots::new(
            lexical_root_path(r"\\server\share\repo"),
            lexical_root_path(r"\\?\UNC\server\share\repo"),
            "/tmp",
        )
        .expect("UNC roots normalize identically");
        assert_eq!(unc.repo(), unc.home());
    }

    #[test]
    fn lexical_root_path_fails_closed_on_relative_and_invalid_roots() {
        for invalid in [
            "",
            ".",
            "..",
            "relative/path",
            r"\\?\",
            r"\\?\UNC\",
            r"\\?\relative",
            r"C:relative\path",
        ] {
            let candidate = lexical_root_path(invalid);
            assert_eq!(
                FilesystemRoots::new(candidate, "/home/dev", "/tmp"),
                Err(ResourceError::NotAbsolute),
                "expected {invalid:?} to fail closed as non-absolute"
            );
        }
    }
}
