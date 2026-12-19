//! Orchestration winclean cote operateur : scan lecture seule, plan, execution.

pub mod residues;

use std::path::{Path, PathBuf};

use chrono::Utc;
use winclean_core::error::CoreError;
use winclean_core::exec::validate_local_path;
use winclean_core::models::{
    ActionTool, Confidence, Issue, ObjectClass, ResultState, RollbackCapability, Severity,
};
use winclean_core::plan::build_plan;
use winclean_core::policy;
use winclean_core::{RepairPlan, ScanReport};
use winclean_dism as dism;
use winclean_drivers as drivers;
use winclean_registry as registry;
use winclean_report::{ActionOutcome, ReportBundle};
use winclean_transaction::{
    recover_interrupted, Checkpoint, Journal, StepRecord, TransactionStatus,
};
use winclean_windows::collect_system_info;

/// Realise un scan en lecture seule. Aucune ecriture dans le systeme.
/// `deep` ajoute DISM /ScanHealth ; `include_drivers` enumere les pilotes.
pub fn scan_system(deep: bool, include_drivers: bool) -> Result<ScanReport, CoreError> {
    let system = collect_system_info();
    let mut issues: Vec<Issue> = Vec::new();
    let mut categories: Vec<String> = vec!["system".into(), "storage".into()];

    // 1. Verification d'espace libre (lecture seule).
    if system.free_bytes > 0 && system.free_bytes < policy::MIN_FREE_BYTES {
        issues.push(
            Issue::new(
                "ISS-DISK-LOW",
                "storage",
                ObjectClass::Other,
                ResultState::Corrupted,
                Severity::High,
                Confidence::High,
                "Espace libre insuffisant pour une reparation sure",
                &format!(
                    "Moins de 2 Gio libres sur {} ({:.2} Gio). Liberer de l'espace avant toute reparation.",
                    system.system_drive,
                    system.free_gb()
                ),
            )
            .with_evidence(vec![system.system_drive.clone()]),
        );
    } else {
        issues.push(
            Issue::new(
                "ISS-DISK-OK",
                "storage",
                ObjectClass::Other,
                ResultState::Intact,
                Severity::Info,
                Confidence::High,
                "Espace disque suffisant",
                &format!(
                    "{:.2} Gio libres sur {}.",
                    system.free_gb(),
                    system.system_drive
                ),
            )
            .with_evidence(vec![system.system_drive.clone()]),
        );
    }

    // 2. Redemarrage en attente.
    if system.reboot_pending {
        issues.push(
            Issue::new(
                "ISS-REBOOT-PENDING",
                "system",
                ObjectClass::Other,
                ResultState::ValidModified,
                Severity::Medium,
                Confidence::High,
                "Redemarrage Windows en attente",
                "Une operation de servicing ou de mise a jour attend un redemarrage. Terminer le redemarrage avant de reparer.",
            )
            .repairable(false),
        );
    }

    // 3. Privileges.
    if !system.is_admin {
        issues.push(
            Issue::new(
                "ISS-NOT-ADMIN",
                "system",
                ObjectClass::Other,
                ResultState::Unknown,
                Severity::Low,
                Confidence::High,
                "Session sans privileges administrateur",
                "Les controles DISM/SFC et les actions de reparation exigent une console administrateur.",
            )
            .repairable(false),
        );
    }

    // 4. Magasin de composants via DISM (lecture seule).
    categories.push("servicing".into());
    match dism::check_health(None) {
        Ok(result) => {
            if result.healthy == Some(true) {
                issues.push(
                    Issue::new(
                        "ISS-CBS-OK",
                        "servicing",
                        ObjectClass::ComponentStore,
                        ResultState::Intact,
                        Severity::Info,
                        Confidence::High,
                        "Magasin de composants sain (DISM CheckHealth)",
                        "DISM ne signale aucune corruption marquee.",
                    )
                    .with_evidence(vec![result.outcome.summary()]),
                );
            } else {
                let mut added = false;
                for i in &result.issues {
                    issues.push(i.clone());
                    added = true;
                }
                if !added {
                    issues.push(
                        Issue::new(
                            "ISS-CBS-REPAIR-NEEDED",
                            "servicing",
                            ObjectClass::ComponentStore,
                            ResultState::Corrupted,
                            Severity::High,
                            Confidence::Medium,
                            "Le magasin de composants necessite une analyse approfondie",
                            "DISM CheckHealth n'a pas confirme la sante du magasin. Lancer DISM ScanHealth ou RestoreHealth.",
                        )
                        .with_evidence(vec![result.outcome.summary()])
                        .repairable(true),
                    );
                }
            }
            if deep
                && !result
                    .issues
                    .iter()
                    .any(|i| i.id.starts_with("SERVICING-FAILED"))
            {
                categories.push("servicing-scan".into());
                match dism::scan_health(None) {
                    Ok(scan) => {
                        if scan.healthy == Some(true) {
                            issues.push(
                                Issue::new(
                                    "ISS-CBS-SCAN-OK",
                                    "servicing",
                                    ObjectClass::ComponentStore,
                                    ResultState::Intact,
                                    Severity::Info,
                                    Confidence::High,
                                    "Analyse approfondie du magasin de composants : aucune corruption",
                                    "DISM ScanHealth n'a detecte aucune corruption.",
                                )
                                .with_evidence(vec![scan.outcome.summary()]),
                            );
                        } else {
                            issues.extend(scan.issues);
                        }
                    }
                    Err(e) => issues.push(
                        Issue::new(
                            "ISS-CBS-SCAN-ERR",
                            "servicing",
                            ObjectClass::ComponentStore,
                            ResultState::Unknown,
                            Severity::Medium,
                            Confidence::Low,
                            "DISM ScanHealth indisponible",
                            &format!("Impossible de lancer DISM ScanHealth : {e}"),
                        )
                        .repairable(false),
                    ),
                }
            }
        }
        Err(e) => {
            issues.push(
                Issue::new(
                    "ISS-DISM-UNAVAILABLE",
                    "servicing",
                    ObjectClass::ComponentStore,
                    ResultState::Unknown,
                    Severity::Medium,
                    Confidence::Low,
                    "DISM indisponible",
                    &format!("Impossible de lancer DISM : {e}"),
                )
                .repairable(false),
            );
        }
    }

    // 5. Audit du registre en lecture seule (R0, aucune correction).
    categories.push("registry".into());
    match registry::audit_rules(&registry::default_rules()) {
        Ok(findings) => {
            let anomalies = registry::findings_to_issues(&findings);
            if anomalies.is_empty() {
                issues.push(Issue::new(
                    "ISS-REG-OK",
                    "registry",
                    ObjectClass::Registry,
                    ResultState::Intact,
                    Severity::Info,
                    Confidence::High,
                    "Audit du registre : aucune anomalie sur les regles documentees",
                    "Les valeurs documentees controlees correspondent ou ne s'appliquent pas.",
                ));
            }
            issues.extend(anomalies);
        }
        Err(e) => issues.push(
            Issue::new(
                "ISS-REG-ERR",
                "registry",
                ObjectClass::Registry,
                ResultState::Unknown,
                Severity::Low,
                Confidence::Low,
                "Audit du registre incomplet",
                &format!("Erreur pendant l'audit : {e}"),
            )
            .repairable(false),
        ),
    }

    // 6. Inventaire des pilotes (lecture seule, aucun package modifie).
    if include_drivers {
        categories.push("drivers".into());
        match drivers::enumerate_packages() {
            Ok(packages) => {
                issues.push(
                    Issue::new(
                        "ISS-DRV-COUNT",
                        "drivers",
                        ObjectClass::Driver,
                        ResultState::Intact,
                        Severity::Info,
                        Confidence::High,
                        &format!("{} packages de pilotes inventores", packages.len()),
                        "Inventaire PnPUtil realise en lecture seule. Aucune suppression automatique.",
                    )
                    .with_evidence(
                        packages
                            .iter()
                            .take(25)
                            .map(|p| p.published_name.clone())
                            .collect(),
                    ),
                );
                issues.extend(drivers::packages_to_issues(&packages));
            }
            Err(e) => issues.push(
                Issue::new(
                    "ISS-DRV-ERR",
                    "drivers",
                    ObjectClass::Driver,
                    ResultState::Unknown,
                    Severity::Low,
                    Confidence::Low,
                    "Inventaire des pilotes indisponible",
                    &format!("pnputil /enum-drivers a echoue : {e}"),
                )
                .repairable(false),
            ),
        }
    }

    let report = ScanReport::new(system, issues, categories);
    Ok(report)
}

/// Construit un plan a partir d'un rapport de scan.
/// Une source de reparation n'est acceptee que si son manifeste est compatible.
pub fn make_plan(report: &ScanReport, source_path: Option<&Path>) -> Result<RepairPlan, CoreError> {
    let source = match source_path {
        Some(path) => {
            validate_local_path(path)?;
            let manifest_path = path.join("winclean-source.json");
            let manifest =
                winclean_reference::load_source_manifest(&manifest_path).map_err(|e| {
                    CoreError::InvalidSource(format!(
                        "manifeste de source requis et lisible ({}): {e}",
                        manifest_path.display()
                    ))
                })?;
            validate_local_path(Path::new(&manifest.path)).map_err(|e| {
                CoreError::InvalidSource(format!(
                    "chemin de source invalide dans le manifeste ({}) : {e}",
                    manifest.path
                ))
            })?;
            policy::validate_source_argument(&manifest.path)?;
            winclean_reference::ensure_repair_source(&report.system, &manifest)?;
            Some(manifest.path)
        }
        None => None,
    };
    Ok(build_plan(&report.system, &report.issues, source))
}

pub fn resolve_local_path(path: &Path, label: &str) -> Result<PathBuf, CoreError> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::InvalidArgument(format!(
            "le chemin {label} ne peut pas etre vide"
        )));
    }
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    validate_local_path(&resolved)?;
    Ok(resolved)
}

/// Execute un plan approuve, avec journal durable et sauvegardes.
/// `approve` doit etre vrai : aucune reparation ne demarre sans consentement explicite.
pub fn execute_plan(
    plan: &RepairPlan,
    approve: bool,
    backup_dir: &Path,
    journal_dir: &Path,
) -> Result<ReportBundle, CoreError> {
    if !approve {
        return Err(CoreError::PolicyViolation(
            "consentement explicite requis : relancer avec --approve apres revue du plan".into(),
        ));
    }
    if plan.actions.iter().any(|a| a.requires_elevation()) && !plan.system.is_admin {
        return Err(CoreError::PolicyViolation(
            "privileges administrateur requis pour executer ce plan".into(),
        ));
    }
    policy::check_reboot_pending(&plan.system)?;
    policy::check_free_space(&plan.system)?;
    let current = winclean_windows::collect_system_info();
    check_current_execution_policy(plan, &current)?;
    for action in &plan.actions {
        policy::ensure_no_automatic_deletion(action)?;
        validate_action_sources(action)?;
        if action.tool == ActionTool::Informational {
            continue;
        }
    }
    let backup_dir = resolve_local_path(backup_dir, "de sauvegarde")?;
    let journal_dir = resolve_local_path(journal_dir, "du journal")?;

    let journal = Journal::open(&journal_dir)?;
    recover_interrupted(&journal)?;

    let rollback = if plan.actions.iter().any(|a| {
        matches!(
            a.tool,
            ActionTool::DismRestoreHealth { .. } | ActionTool::SfcScannow
        )
    }) {
        RollbackCapability::NotGuaranteed
    } else {
        RollbackCapability::ManualRestorePossible
    };

    let mut tx = journal.create(
        &format!("Plan {}", plan.id),
        Some(plan.id.clone()),
        rollback,
    )?;
    journal.set_status(&mut tx, TransactionStatus::Running)?;

    let mut outcomes: Vec<ActionOutcome> = Vec::new();
    let mut all_success = true;
    let mut any_reboot = false;

    for (index, action) in plan.actions.iter().enumerate() {
        let started = Utc::now().to_rfc3339();
        let result = run_action(action, &backup_dir, &mut any_reboot);
        let finished = Utc::now().to_rfc3339();

        let (success, exit_code, summary, logs) = match result {
            Ok((outcome, logs)) => (
                outcome.success(),
                outcome.exit_code,
                outcome.summary(),
                logs,
            ),
            Err(e) => (false, None, format!("erreur : {e}"), vec![e.to_string()]),
        };
        // Les actions de diagnostic non reussies (ex. DISM sans admin) restent des echecs.
        if !success {
            all_success = false;
        }
        let step = StepRecord {
            step_index: index + 1,
            action_id: action.id.clone(),
            title: action.title.clone(),
            target: action.target.clone(),
            source: action.source.clone(),
            command: summary.clone(),
            exit_code,
            success,
            summary: summary.clone(),
            log_file: None,
            started_at_utc: started.clone(),
            finished_at_utc: finished.clone(),
            checkpoint: Some(Checkpoint {
                name: format!("step-{}", index + 1),
                at_utc: finished.clone(),
                detail: if success { "ok".into() } else { "echec".into() },
            }),
        };
        let log_text = logs.join("\n");
        journal.record_step(&mut tx, step, &log_text)?;

        outcomes.push(ActionOutcome {
            action_id: action.id.clone(),
            title: action.title.clone(),
            success,
            exit_code,
            summary,
            log_lines: logs,
            started_at_utc: started,
            finished_at_utc: finished,
        });
    }

    let status = if any_reboot {
        TransactionStatus::AwaitingReboot
    } else if all_success {
        TransactionStatus::Completed
    } else {
        TransactionStatus::Failed
    };
    journal.set_status(&mut tx, status)?;

    // Verification apres reparation : scan rapide en lecture seule.
    let after = scan_system(false, false).ok();

    let mut bundle = ReportBundle::new(ScanReport::new(
        plan.system.clone(),
        plan.issues.clone(),
        vec!["plan".into()],
    ));
    bundle.plan = Some(plan.clone());
    bundle.outcomes = outcomes;
    bundle.after = after;
    Ok(bundle)
}

fn check_current_execution_policy(
    plan: &RepairPlan,
    current: &winclean_core::models::SystemInfo,
) -> Result<(), CoreError> {
    if plan.actions.iter().any(|a| a.requires_elevation()) && !current.is_admin {
        return Err(CoreError::PolicyViolation(
            "privileges administrateur requis pour executer ce plan (etat courant)".into(),
        ));
    }
    policy::check_reboot_pending(current)?;
    policy::check_free_space(current)?;
    Ok(())
}

fn validate_action_sources(action: &winclean_core::models::RepairAction) -> Result<(), CoreError> {
    let mut sources: Vec<&str> = Vec::new();
    if let Some(source) = action.source.as_deref() {
        sources.push(source);
    }
    if let ActionTool::DismRestoreHealth {
        source: Some(source),
    } = &action.tool
    {
        if !sources.contains(&source.as_str()) {
            sources.push(source);
        }
    }
    for source in sources {
        policy::validate_source_argument(source)?;
        validate_local_path(Path::new(source))?;
    }
    Ok(())
}

fn run_action(
    action: &winclean_core::models::RepairAction,
    backup_dir: &Path,
    any_reboot: &mut bool,
) -> Result<(winclean_core::exec::CommandOutcome, Vec<String>), CoreError> {
    let mut with_reboot = |outcome: winclean_core::exec::CommandOutcome, logs: Vec<String>| {
        if outcome.reboot_required() {
            *any_reboot = true;
        }
        (outcome, logs)
    };
    match &action.tool {
        ActionTool::DismCheckHealth => {
            let r = dism::check_health(None)?;
            let logs = vec![r.outcome.stdout.clone(), r.outcome.stderr.clone()];
            Ok(with_reboot(r.outcome, logs))
        }
        ActionTool::DismScanHealth => {
            let r = dism::scan_health(None)?;
            let logs = vec![r.outcome.stdout.clone(), r.outcome.stderr.clone()];
            Ok(with_reboot(r.outcome, logs))
        }
        ActionTool::DismRestoreHealth { source } => {
            let src = source.as_ref().map(PathBuf::from);
            let r = dism::restore_health(None, src.as_deref())?;
            let logs = vec![r.outcome.stdout.clone(), r.outcome.stderr.clone()];
            Ok(with_reboot(r.outcome, logs))
        }
        ActionTool::SfcScannow => {
            let r = dism::sfc_scannow()?;
            let logs = vec![r.outcome.stdout.clone(), r.outcome.stderr.clone()];
            Ok(with_reboot(r.outcome, logs))
        }
        ActionTool::PnpUtilExport => {
            let dest = backup_dir
                .join("drivers")
                .join(Utc::now().format("%Y%m%d-%H%M%S").to_string());
            let exported = drivers::export_all(&dest)?;
            let logs = vec![format!("export vers {}", exported.display())];
            Ok((
                winclean_core::exec::CommandOutcome {
                    program: "pnputil.exe".into(),
                    args: vec![
                        "/export-driver".into(),
                        "*".into(),
                        dest.to_string_lossy().to_string(),
                    ],
                    exit_code: Some(0),
                    stdout: format!("{} packages exportes", exported.display()),
                    stderr: String::new(),
                    duration_ms: 0,
                    timed_out: false,
                },
                logs,
            ))
        }
        ActionTool::RegistryExport { key } => {
            let file_name = format!(
                "{}-{}.reg",
                key.replace(['\\', ' '], "_"),
                Utc::now().format("%Y%m%d-%H%M%S")
            );
            let dest = backup_dir.join("registry").join(file_name);
            let saved = registry::export_key(key, &dest)?;
            let logs = vec![format!("sauvegarde registre : {}", saved.display())];
            Ok((
                winclean_core::exec::CommandOutcome {
                    program: "reg.exe".into(),
                    args: vec![
                        "export".into(),
                        key.clone(),
                        saved.to_string_lossy().to_string(),
                    ],
                    exit_code: Some(0),
                    stdout: format!("sauvegarde creee : {}", saved.display()),
                    stderr: String::new(),
                    duration_ms: 0,
                    timed_out: false,
                },
                logs,
            ))
        }
        ActionTool::PnpUtilEnum => {
            let packages = drivers::enumerate_packages()?;
            Ok((
                winclean_core::exec::CommandOutcome {
                    program: "pnputil.exe".into(),
                    args: vec!["/enum-drivers".into()],
                    exit_code: Some(0),
                    stdout: format!("{} packages", packages.len()),
                    stderr: String::new(),
                    duration_ms: 0,
                    timed_out: false,
                },
                vec![format!("{} packages inventories", packages.len())],
            ))
        }
        ActionTool::RegistryFix => Err(CoreError::PolicyViolation(
            "aucune correction automatique du registre n'est activee sans regle testee et signee"
                .into(),
        )),
        ActionTool::Informational => Ok((
            winclean_core::exec::CommandOutcome {
                program: "information".into(),
                args: vec![],
                exit_code: Some(0),
                stdout: action.description.clone(),
                stderr: String::new(),
                duration_ms: 0,
                timed_out: false,
            },
            vec![action.description.clone()],
        )),
    }
}

/// Exporte un rapport de scan en HTML.
pub fn export_scan_html(report: &ScanReport, path: &Path) -> Result<(), CoreError> {
    let bundle = ReportBundle::new(report.clone());
    bundle.write_html(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use winclean_core::models::SystemInfo;

    fn healthy_system() -> SystemInfo {
        SystemInfo {
            product_name: "Windows 11".into(),
            edition: "Pro".into(),
            display_version: "23H2".into(),
            build: 22631,
            ubr: 3000,
            architecture: "x64".into(),
            language: "fr-FR".into(),
            windows_dir: "C:\\Windows".into(),
            system_drive: "C:".into(),
            free_bytes: 50 * 1024 * 1024 * 1024,
            total_bytes: 200 * 1024 * 1024 * 1024,
            ram_bytes: 16 * 1024 * 1024 * 1024,
            is_admin: true,
            reboot_pending: false,
            bitlocker_status: None,
            captured_at_utc: "2026-12-18T00:00:00Z".into(),
        }
    }

    #[test]
    fn current_policy_rejects_non_admin_even_if_plan_claimed_admin() {
        let snapshot = healthy_system();
        let plan = build_plan(&snapshot, &[], None);
        let mut current = healthy_system();
        current.is_admin = false;
        assert!(check_current_execution_policy(&plan, &current).is_err());

        current.is_admin = true;
        assert!(check_current_execution_policy(&plan, &current).is_ok());
    }

    #[test]
    fn current_policy_rejects_reboot_pending_or_low_free_space() {
        let snapshot = healthy_system();
        let plan = build_plan(&snapshot, &[], None);

        let mut current = healthy_system();
        current.reboot_pending = true;
        assert!(check_current_execution_policy(&plan, &current).is_err());

        let mut current = healthy_system();
        current.free_bytes = policy::MIN_FREE_BYTES - 1;
        assert!(check_current_execution_policy(&plan, &current).is_err());
    }

    #[test]
    fn current_policy_does_not_trust_requires_admin_flag() {
        let snapshot = healthy_system();
        let mut plan = build_plan(&snapshot, &[], None);
        plan.actions[0].requires_admin = false;
        let mut current = healthy_system();
        current.is_admin = false;
        assert!(check_current_execution_policy(&plan, &current).is_err());
    }

    #[test]
    fn backup_dir_is_resolved_locally_and_rejects_unsafe_paths() {
        let resolved = resolve_local_path(Path::new("backups"), "de sauvegarde").unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("backups"));
        assert!(resolve_local_path(Path::new(""), "de sauvegarde").is_err());
        assert!(resolve_local_path(Path::new(r"\\server\share\backups"), "de sauvegarde").is_err());
        assert!(resolve_local_path(Path::new(r"C:\backups\..\Windows"), "de sauvegarde").is_err());
        assert!(resolve_local_path(Path::new(r"..\backups"), "de sauvegarde").is_err());
    }

    #[test]
    fn journal_dir_rejects_unc_traversal_and_empty_paths() {
        let resolved = resolve_local_path(Path::new("journal"), "du journal").unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("journal"));
        assert!(resolve_local_path(Path::new(""), "du journal").is_err());
        assert!(resolve_local_path(Path::new(r"\\server\share\journal"), "du journal").is_err());
        assert!(resolve_local_path(Path::new(r"C:\journal\..\Windows"), "du journal").is_err());
        assert!(resolve_local_path(Path::new(r"..\journal"), "du journal").is_err());
    }
}
