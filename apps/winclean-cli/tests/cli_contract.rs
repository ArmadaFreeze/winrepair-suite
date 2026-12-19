//! Tests d'integration du contrat CLI : scan en lecture seule, plan, refus sans consentement.

use std::path::Path;
use std::process::Command;

use winclean_cli as orch;
use winclean_core::models::ActionTool;
use winclean_core::ScanReport;

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn load_sample() -> ScanReport {
    let data = std::fs::read_to_string(fixture("sample-scan.json")).expect("fixture lisible");
    serde_json::from_str(&data).expect("fixture valide")
}

#[test]
fn scan_fixture_is_read_only_and_plan_is_minimal() {
    let report = load_sample();
    assert!(report.read_only);
    let plan = orch::make_plan(&report, None).expect("plan");
    // Aucune anomalie de composant : controle non destructif + sauvegarde de la cle de registre.
    assert_eq!(plan.actions.len(), 2);
    assert_eq!(
        plan.actions[0].tool,
        winclean_core::models::ActionTool::DismCheckHealth
    );
    assert!(matches!(
        plan.actions[1].tool,
        winclean_core::models::ActionTool::RegistryExport { .. }
    ));
    assert!(plan.actions.iter().all(|a| !a.needs_confirmation()));
}

#[test]
fn plan_rejects_incompatible_source_manifest() {
    let report = load_sample();
    let dir = std::env::temp_dir().join(format!("winclean-src-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(
        fixture("source-manifest-incompatible.json"),
        dir.join("winclean-source.json"),
    )
    .unwrap();
    let result = orch::make_plan(&report, Some(&dir));
    assert!(result.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

fn write_source_manifest(name: &str, source_path: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("winclean-src-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = serde_json::json!({
        "path": source_path,
        "edition": "Professional",
        "architecture": "x64",
        "build": 22631,
        "ubr": 3000,
        "language": "fr-FR",
        "sha256": null,
        "signature_verified": true,
        "official_microsoft": true
    });
    std::fs::write(
        dir.join("winclean-source.json"),
        serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    dir
}

#[test]
fn plan_rejects_unsafe_source_paths_from_manifest() {
    let report = load_sample();
    for (name, path) in [
        ("unc", r"\\server\share\install.wim"),
        ("traversal", r"C:\sources\..\Windows\winre.wim"),
        ("relative", r"sources\install.wim"),
    ] {
        let dir = write_source_manifest(name, path);
        let result = orch::make_plan(&report, Some(&dir));
        assert!(result.is_err(), "chemin accepte a tort : {path}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn plan_verifies_declared_source_hash() {
    let mut report = load_sample();
    report.issues.push(winclean_core::Issue::new(
        "ISS-CBS-CORRUPT",
        "servicing",
        winclean_core::ObjectClass::ComponentStore,
        winclean_core::ResultState::Corrupted,
        winclean_core::Severity::High,
        winclean_core::Confidence::High,
        "Magasin de composants corrompu",
        "DISM CheckHealth signale une corruption.",
    ));
    let dir = std::env::temp_dir().join(format!(
        "winclean-src-hash-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("install.wim");
    std::fs::write(&image, b"image de reference").unwrap();
    let hash = winclean_reference::sha256_file(&image).unwrap();
    let manifest = serde_json::json!({
        "path": image.to_string_lossy(),
        "edition": "Professional",
        "architecture": "x64",
        "build": 22631,
        "ubr": 3000,
        "language": "fr-FR",
        "sha256": hash,
        "signature_verified": true,
        "official_microsoft": true
    });
    std::fs::write(
        dir.join("winclean-source.json"),
        serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    let plan = orch::make_plan(&report, Some(&dir)).expect("source avec empreinte valide");
    assert!(plan
        .actions
        .iter()
        .any(|a| a.source.as_deref() == Some(image.to_string_lossy().as_ref())));

    std::fs::write(&image, b"image alteree").unwrap();
    assert!(orch::make_plan(&report, Some(&dir)).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repair_rejects_unsafe_plan_source_before_journal() {
    let report = load_sample();
    let mut plan = orch::make_plan(&report, None).unwrap();
    let unsafe_source = r"\\server\share\install.wim".to_string();
    plan.actions[0].tool = ActionTool::DismRestoreHealth {
        source: Some(unsafe_source.clone()),
    };
    plan.actions[0].source = Some(unsafe_source);
    let dir = std::env::temp_dir().join(format!("winclean-unsafe-source-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let result = orch::execute_plan(&plan, true, &dir.join("backups"), &dir.join("journal"));
    assert!(result.is_err());
    assert!(!dir.join("journal").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repair_without_consent_is_refused() {
    let report = load_sample();
    let plan = orch::make_plan(&report, None).unwrap();
    let dir = std::env::temp_dir().join(format!("winclean-noconsent-{}", std::process::id()));
    let result = orch::execute_plan(&plan, false, &dir.join("backups"), &dir.join("journal"));
    assert!(result.is_err());
    assert!(!dir.join("journal").exists());
}

#[test]
fn cli_rejects_unc_file_arguments_before_access() {
    let scan_fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("racine du workspace")
        .join("tests")
        .join("fixtures")
        .join("sample-scan.json");
    let scan_fixture = scan_fixture
        .to_str()
        .expect("chemin de fixture UTF-8")
        .to_string();
    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "scan-out",
            vec![
                "scan".into(),
                "--out".into(),
                r"\\server\share\winclean-reports".into(),
            ],
        ),
        (
            "plan-input",
            vec![
                "plan".into(),
                "--input".into(),
                r"\\server\share\scan.json".into(),
            ],
        ),
        (
            "plan-out",
            vec![
                "plan".into(),
                "--input".into(),
                scan_fixture.clone(),
                "--out".into(),
                r"\\server\share\plan.json".into(),
            ],
        ),
        (
            "repair-plan",
            vec![
                "repair".into(),
                "--plan".into(),
                r"\\server\share\plan.json".into(),
                "--approve".into(),
            ],
        ),
        (
            "export-html-input",
            vec![
                "export-html".into(),
                "--input".into(),
                r"\\server\share\report.json".into(),
                "--out".into(),
                "rapport-local.html".into(),
            ],
        ),
        (
            "export-html-out",
            vec![
                "export-html".into(),
                "--input".into(),
                scan_fixture,
                "--out".into(),
                r"\\server\share\rapport.html".into(),
            ],
        ),
        (
            "history",
            vec![
                "history".into(),
                "--journal-dir".into(),
                r"\\server\share\winclean-journal".into(),
            ],
        ),
        (
            "recover",
            vec![
                "recover".into(),
                "--journal-dir".into(),
                r"\\server\share\winclean-journal".into(),
            ],
        ),
        (
            "sources-verify",
            vec![
                "sources".into(),
                "verify".into(),
                r"\\server\share\source.json".into(),
            ],
        ),
        (
            "sources-hash",
            vec![
                "sources".into(),
                "hash".into(),
                r"\\server\share\image.wim".into(),
            ],
        ),
        (
            "drivers-export",
            vec![
                "drivers".into(),
                "export".into(),
                r"\\server\share\drivers".into(),
            ],
        ),
        (
            "registry-export",
            vec![
                "registry".into(),
                "export".into(),
                r"HKLM\SYSTEM".into(),
                r"\\server\share\save.reg".into(),
            ],
        ),
    ];

    for (name, args) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_winclean"))
            .args(&args)
            .output()
            .expect("lancer winclean");
        assert_eq!(output.status.code(), Some(1), "cas: {name}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("UNC"), "cas {name}, stderr: {stderr}");
    }
}

#[test]
fn repair_rejects_unsafe_report_dir_before_any_action() {
    let plan = orch::make_plan(&load_sample(), None).expect("plan de test");
    let dir = std::env::temp_dir().join(format!(
        "winclean-repair-report-dir-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let plan_path = dir.join("plan.json");
    std::fs::write(&plan_path, serde_json::to_string_pretty(&plan).unwrap()).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_winclean"))
        .args(["repair", "--plan"])
        .arg(&plan_path)
        .args([
            "--report-dir",
            r"\\server\share\winclean-reports",
            "--approve",
        ])
        .output()
        .expect("lancer winclean");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("UNC"), "stderr: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn update_install_without_approval_is_refused_before_file_access() {
    let output = Command::new(env!("CARGO_BIN_EXE_winclean"))
        .args([
            "update",
            "install",
            "--manifest",
            "manifest-that-does-not-exist.json",
            "--artifact",
            "installer-that-does-not-exist.msi",
        ])
        .output()
        .expect("lancer winclean");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--approve"), "stderr: {stderr}");
}

#[test]
fn update_download_without_approval_is_refused_before_creating_output() {
    let out = std::env::temp_dir().join(format!(
        "winclean-update-no-approval-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_winclean"))
        .args([
            "update",
            "download",
            "--manifest-url",
            "https://example.invalid/update-manifest.json",
            "--artifact-url",
            "https://example.invalid/update.msi",
            "--out",
        ])
        .arg(&out)
        .output()
        .expect("lancer winclean");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        !out.exists(),
        "aucun dossier ne doit etre cree sans approbation"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--approve"), "stderr: {stderr}");
}

#[test]
fn update_download_rejects_http_before_creating_output() {
    let out = std::env::temp_dir().join(format!(
        "winclean-update-http-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_winclean"))
        .args([
            "update",
            "download",
            "--manifest-url",
            "http://example.invalid/update-manifest.json",
            "--artifact-url",
            "https://example.invalid/update.msi",
            "--out",
        ])
        .arg(&out)
        .arg("--approve")
        .output()
        .expect("lancer winclean");

    assert_eq!(output.status.code(), Some(1));
    assert!(!out.exists(), "aucun dossier ne doit etre cree pour HTTP");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("HTTPS"), "stderr: {stderr}");
}

#[test]
fn update_download_rejects_unsafe_output_directory_before_creating_it() {
    let output = Command::new(env!("CARGO_BIN_EXE_winclean"))
        .args([
            "update",
            "download",
            "--manifest-url",
            "https://example.invalid/update-manifest.json",
            "--artifact-url",
            "https://example.invalid/update.msi",
            "--out",
            r"\\server\share\winclean-update",
            "--approve",
        ])
        .output()
        .expect("lancer winclean");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("UNC"), "stderr: {stderr}");
}

#[test]
fn update_commands_reject_unc_paths_before_file_access() {
    for (name, args) in [
        (
            "verify-manifest",
            vec![
                "update",
                "verify",
                "--manifest",
                r"\\server\share\update-manifest.json",
                "--artifact",
                "installer.msi",
            ],
        ),
        (
            "verify-artifact",
            vec![
                "update",
                "verify",
                "--manifest",
                "update-manifest.json",
                "--artifact",
                r"\\server\share\installer.msi",
            ],
        ),
        (
            "install-manifest",
            vec![
                "update",
                "install",
                "--manifest",
                r"\\server\share\update-manifest.json",
                "--artifact",
                "installer.msi",
                "--approve",
            ],
        ),
        (
            "install-artifact",
            vec![
                "update",
                "install",
                "--manifest",
                "update-manifest.json",
                "--artifact",
                r"\\server\share\installer.msi",
                "--approve",
            ],
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_winclean"))
            .args(&args)
            .output()
            .expect("lancer winclean");
        assert_eq!(output.status.code(), Some(1), "cas: {name}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("UNC"), "cas {name}, stderr: {stderr}");
    }
}

#[test]
fn residues_help_exposes_json_output() {
    let output = Command::new(env!("CARGO_BIN_EXE_winclean"))
        .args(["residues", "--help"])
        .output()
        .expect("lancer winclean");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--json"), "stdout: {stdout}");
}
