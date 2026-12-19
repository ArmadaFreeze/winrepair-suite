use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use winclean_cli as orch;
use winclean_core::error::CoreError;
use winclean_core::plan::summarize;
use winclean_core::RepairPlan;
use winclean_core::ScanReport;
use winclean_report::ReportBundle;
use winclean_transaction::{recover_interrupted, Journal};
use winclean_windows::collect_system_info;

const EMBEDDED_PUBLISHER_THUMBPRINT: Option<&str> = option_env!("WINCLEAN_PUBLISHER_THUMBPRINT");

fn resolve_publisher_thumbprint(
    embedded: Option<&str>,
    provided: Option<String>,
) -> Result<String, CoreError> {
    let normalize = |value: &str| -> Result<String, CoreError> {
        let value = value.trim();
        if value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(CoreError::InvalidArgument(
                "l'empreinte d'editeur doit contenir exactement 40 caracteres hexadecimaux".into(),
            ));
        }
        Ok(value.to_ascii_uppercase())
    };

    let embedded = embedded.map(normalize).transpose()?;
    let provided = provided.map(|value| normalize(&value)).transpose()?;
    match (embedded, provided) {
        (Some(anchor), Some(candidate)) if candidate != anchor => {
            Err(CoreError::PolicyViolation(
                "--publisher-thumbprint ne peut pas remplacer l'ancre integree au binaire".into(),
            ))
        }
        (Some(anchor), _) => Ok(anchor),
        (None, Some(candidate)) => Ok(candidate),
        (None, None) => Err(CoreError::InvalidArgument(
            "empreinte d'editeur absente : utiliser --publisher-thumbprint ou compiler avec WINCLEAN_PUBLISHER_THUMBPRINT"
                .into(),
        )),
    }
}

#[derive(Parser)]
#[command(
    name = "winclean",
    version,
    about = "winclean Suite - diagnostic et reparation prudente de Windows (Rust)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Affiche l'identite du systeme Windows (lecture seule)
    Info {
        #[arg(long)]
        json: bool,
    },
    /// Scan en lecture seule, sans aucune modification
    Scan {
        /// Ajoute DISM /ScanHealth (plus long)
        #[arg(long)]
        deep: bool,
        /// Ajoute l'inventaire des pilotes via PnPUtil
        #[arg(long)]
        drivers: bool,
        /// Dossier de sortie des rapports
        #[arg(long, default_value = "reports")]
        out: PathBuf,
    },
    /// Inventorie les residus connus en lecture seule
    Residues {
        #[arg(long)]
        json: bool,
    },
    /// Construit un plan de reparation a partir d'un rapport de scan
    Plan {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        source: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Execute un plan approuve (consentement explicite obligatoire)
    Repair {
        #[arg(long)]
        plan: PathBuf,
        /// Consentement explicite : sans cette option, rien n'est execute
        #[arg(long)]
        approve: bool,
        /// Affiche le plan sans executer
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value = "backups")]
        backup_dir: PathBuf,
        #[arg(long, default_value = "journal")]
        journal_dir: PathBuf,
        #[arg(long, default_value = "reports")]
        report_dir: PathBuf,
    },
    /// Exporte un rapport de scan (JSON) en HTML
    ExportHtml {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Affiche l'historique des transactions
    History {
        #[arg(long, default_value = "journal")]
        journal_dir: PathBuf,
    },
    /// Marque les transactions interrompues et indique la reprise sure
    Recover {
        #[arg(long, default_value = "journal")]
        journal_dir: PathBuf,
    },
    /// Outils sur les sources de reference
    Sources {
        #[command(subcommand)]
        command: SourcesCommands,
    },
    /// Outils pilotes (PnPUtil)
    Drivers {
        #[command(subcommand)]
        command: DriversCommands,
    },
    /// Verifie une mise a jour signee avant installation
    Update {
        #[command(subcommand)]
        command: UpdateCommands,
    },
    /// Outils registre (audit et sauvegarde uniquement)
    Registry {
        #[command(subcommand)]
        command: RegistryCommands,
    },
}

#[derive(Subcommand)]
enum SourcesCommands {
    /// Verifie un manifeste de source contre le systeme courant
    Verify { manifest: PathBuf },
    /// Calcule l'empreinte SHA-256 d'une image (lecture seule)
    Hash { file: PathBuf },
}

#[derive(Subcommand)]
enum UpdateCommands {
    /// Verifie le manifeste, le SHA-256 et la signature Authenticode d'un artefact
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        artifact: PathBuf,
        /// Empreinte SHA-1 du certificat d'editeur autorise
        #[arg(long)]
        publisher_thumbprint: Option<String>,
    },
    /// Telecharge explicitement le manifeste et l'artefact, puis les verifie
    Download {
        #[arg(long)]
        manifest_url: String,
        #[arg(long)]
        artifact_url: String,
        #[arg(long)]
        out: PathBuf,
        /// Consentement explicite pour telecharger et verifier les artefacts demandes
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        publisher_thumbprint: Option<String>,
    },
    /// Installe un MSI apres verification Authenticode et consentement explicite
    Install {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long)]
        publisher_thumbprint: Option<String>,
        #[arg(long)]
        approve: bool,
    },
}

#[derive(Subcommand)]
enum DriversCommands {
    /// Enumere les packages de pilotes
    List,
    /// Exporte tous les pilotes vers un dossier absolu
    Export { dest: PathBuf },
}

#[derive(Subcommand)]
enum RegistryCommands {
    /// Audit en lecture seule des regles documentees
    Audit,
    /// Sauvegarde une cle de registre (rm .reg export)
    Export { key: String, out: PathBuf },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<(), CoreError> {
    match cli.command {
        Commands::Info { json } => {
            let info = collect_system_info();
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("Produit        : {}", info.product_name);
                println!("Edition        : {}", info.edition);
                println!(
                    "Version        : {} (build {})",
                    info.display_version,
                    info.build_full()
                );
                println!("Architecture   : {}", info.architecture);
                println!("Langue         : {}", info.language);
                println!("Dossier Windows: {}", info.windows_dir);
                println!(
                    "Espace libre   : {:.2} Gio / {:.2} Gio",
                    info.free_bytes as f64 / 1024.0 / 1024.0 / 1024.0,
                    info.total_bytes as f64 / 1024.0 / 1024.0 / 1024.0
                );
                println!(
                    "Memoire RAM    : {:.2} Gio",
                    info.ram_bytes as f64 / 1024.0 / 1024.0 / 1024.0
                );
                println!(
                    "Administrateur : {}",
                    if info.is_admin { "oui" } else { "non" }
                );
                println!(
                    "Redemarrage    : {}",
                    if info.reboot_pending {
                        "en attente"
                    } else {
                        "non"
                    }
                );
            }
            Ok(())
        }
        Commands::Scan { deep, drivers, out } => {
            let out = orch::resolve_local_path(&out, "des rapports")?;
            let report = orch::scan_system(deep, drivers)?;
            let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
            std::fs::create_dir_all(&out)?;
            let json_path = out.join(format!("winclean-scan-{stamp}.json"));
            let html_path = out.join(format!("winclean-scan-{stamp}.html"));
            std::fs::write(&json_path, serde_json::to_string_pretty(&report)?)?;
            orch::export_scan_html(&report, &html_path)?;

            println!("Scan termine (lecture seule) : {}", report.summary_text());
            for issue in report.anomalies() {
                println!(
                    "  - [{}] {} : {}",
                    issue.severity.label(),
                    issue.title,
                    issue.reason
                );
            }
            println!("Rapport JSON : {}", json_path.display());
            println!("Rapport HTML : {}", html_path.display());
            Ok(())
        }
        Commands::Residues { json } => {
            let inventory = orch::residues::scan_default_locations()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&inventory)?);
            } else {
                println!("Inventaire des residus (lecture seule ; aucune suppression).");
                for entry in &inventory.entries {
                    let status = match entry.status {
                        orch::residues::ResidueScanStatus::Scanned => "analyse",
                        orch::residues::ResidueScanStatus::Missing => "absent",
                        orch::residues::ResidueScanStatus::SkippedLink => "lien ignore",
                    };
                    println!(
                        "{} | {} | {} | {} fichier(s) | {} octets",
                        entry.category.label(),
                        entry.path,
                        status,
                        entry.file_count,
                        entry.bytes
                    );
                }
            }
            Ok(())
        }
        Commands::Plan { input, source, out } => {
            let input = orch::resolve_local_path(&input, "du rapport")?;
            let out = out
                .map(|path| orch::resolve_local_path(&path, "du plan"))
                .transpose()?;
            let data = std::fs::read_to_string(&input)?;
            let report: ScanReport = serde_json::from_str(&data)?;
            let plan = orch::make_plan(&report, source.as_deref())?;
            print!("{}", summarize(&plan));
            for note in &plan.notes {
                println!("Note : {note}");
            }
            let target = match out {
                Some(path) => path,
                None => orch::resolve_local_path(
                    Path::new(&format!("winclean-plan-{}.json", plan.id)),
                    "du plan",
                )?,
            };
            std::fs::write(&target, serde_json::to_string_pretty(&plan)?)?;
            println!("Plan enregistre : {}", target.display());
            Ok(())
        }
        Commands::Repair {
            plan,
            approve,
            dry_run,
            backup_dir,
            journal_dir,
            report_dir,
        } => {
            let plan = orch::resolve_local_path(&plan, "du plan")?;
            let data = std::fs::read_to_string(&plan)?;
            let plan: RepairPlan = serde_json::from_str(&data)?;
            print!("{}", summarize(&plan));
            for note in &plan.notes {
                println!("Note : {note}");
            }
            if dry_run {
                println!("Mode simulation : aucune action executee.");
                return Ok(());
            }
            // Valide le dossier de rapports avant toute execution : un chemin invalide
            // ne doit pas laisser des actions executees sans rapport ecrit.
            let report_dir = orch::resolve_local_path(&report_dir, "des rapports")?;
            let bundle = orch::execute_plan(&plan, approve, &backup_dir, &journal_dir)?;
            std::fs::create_dir_all(&report_dir)?;
            let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
            let json_path = report_dir.join(format!("winclean-rapport-{stamp}.json"));
            let html_path = report_dir.join(format!("winclean-rapport-{stamp}.html"));
            bundle.write_json(&json_path)?;
            bundle.write_html(&html_path)?;
            let s = bundle.summarize();
            println!(
                "Execution terminee : {} action(s) reussie(s), {} echec(s).",
                s.actions_succeeded, s.actions_failed
            );
            println!("Rapport JSON : {}", json_path.display());
            println!("Rapport HTML : {}", html_path.display());
            Ok(())
        }
        Commands::ExportHtml { input, out } => {
            let input = orch::resolve_local_path(&input, "du rapport")?;
            let out = orch::resolve_local_path(&out, "du rapport HTML")?;
            let data = std::fs::read_to_string(&input)?;
            if let Ok(bundle) = serde_json::from_str::<ReportBundle>(&data) {
                bundle.write_html(&out)?;
            } else {
                let report: ScanReport = serde_json::from_str(&data)?;
                orch::export_scan_html(&report, &out)?;
            }
            println!("Rapport HTML ecrit : {}", out.display());
            Ok(())
        }
        Commands::History { journal_dir } => {
            let journal_dir = orch::resolve_local_path(&journal_dir, "du journal")?;
            let journal = Journal::open(&journal_dir)?;
            let list = journal.list()?;
            if list.is_empty() {
                println!("Aucune transaction.");
            }
            for tx in list {
                println!(
                    "{} | {:?} | {} | {} etapes | rollback: {} ({})",
                    tx.id,
                    tx.status,
                    tx.created_at_utc,
                    tx.steps.len(),
                    tx.rollback.capability.label(),
                    tx.rollback.detail
                );
            }
            Ok(())
        }
        Commands::Recover { journal_dir } => {
            let journal_dir = orch::resolve_local_path(&journal_dir, "du journal")?;
            let journal = Journal::open(&journal_dir)?;
            let recovered = recover_interrupted(&journal)?;
            if recovered.is_empty() {
                println!("Aucune transaction interrompue.");
            }
            for tx in recovered {
                println!(
                    "Transaction {} marquee interrompue : {} etape(s) enregistree(s), verifier avant reprise.",
                    tx.id,
                    tx.steps.len()
                );
            }
            Ok(())
        }
        Commands::Sources { command } => match command {
            SourcesCommands::Verify { manifest } => {
                let manifest = orch::resolve_local_path(&manifest, "du manifeste")?;
                let source = winclean_reference::load_source_manifest(&manifest)?;
                let system = collect_system_info();
                let verdict = winclean_reference::validate_source(&system, &source);
                println!("{}", serde_json::to_string_pretty(&verdict)?);
                Ok(())
            }
            SourcesCommands::Hash { file } => {
                let file = orch::resolve_local_path(&file, "de l'image")?;
                let hash = winclean_reference::sha256_file(&file)?;
                println!("{hash}  {}", file.display());
                Ok(())
            }
        },
        Commands::Drivers { command } => match command {
            DriversCommands::List => {
                let packages = winclean_drivers::enumerate_packages()?;
                for p in &packages {
                    let cat =
                        winclean_drivers::classify(p.class_name.as_deref(), &p.published_name);
                    println!(
                        "{} | {:?} | {} | {} | {}",
                        p.published_name,
                        cat,
                        p.original_name.as_deref().unwrap_or("-"),
                        p.provider.as_deref().unwrap_or("-"),
                        p.version.as_deref().unwrap_or("-")
                    );
                }
                println!(
                    "Total : {} packages (aucune suppression automatique)",
                    packages.len()
                );
                Ok(())
            }
            DriversCommands::Export { dest } => {
                let path = winclean_drivers::export_all(&dest)?;
                println!("Pilotes exportes vers {}", path.display());
                Ok(())
            }
        },
        Commands::Update { command } => match command {
            UpdateCommands::Verify {
                manifest,
                artifact,
                publisher_thumbprint,
            } => {
                let manifest = orch::resolve_local_path(&manifest, "du manifeste")?;
                let artifact = orch::resolve_local_path(&artifact, "de l'artefact")?;
                let manifest = winclean_reference::UpdateManifest::load(&manifest)?;
                let publisher_thumbprint = resolve_publisher_thumbprint(
                    EMBEDDED_PUBLISHER_THUMBPRINT,
                    publisher_thumbprint,
                )?;
                let verification = winclean_reference::verify_update_artifact(
                    &manifest,
                    &artifact,
                    &publisher_thumbprint,
                )?;
                println!("{}", serde_json::to_string_pretty(&verification)?);
                Ok(())
            }
            UpdateCommands::Download {
                manifest_url,
                artifact_url,
                out,
                approve,
                publisher_thumbprint,
            } => {
                if !approve {
                    return Err(CoreError::PolicyViolation(
                        "telechargement de mise a jour refuse : utiliser --approve apres verification des URL"
                            .into(),
                    ));
                }
                winclean_reference::validate_https_url(&manifest_url)?;
                winclean_reference::validate_https_url(&artifact_url)?;
                let out = orch::resolve_local_path(&out, "de telechargement")?;
                std::fs::create_dir_all(&out)?;
                let manifest_path = out.join("update-manifest.json");
                winclean_reference::download_https_file(&manifest_url, &manifest_path)?;
                let manifest = winclean_reference::UpdateManifest::load(&manifest_path)?;
                let artifact_name = std::path::Path::new(&manifest.artifact.name);
                if artifact_name.file_name() != Some(artifact_name.as_os_str())
                    || manifest.artifact.name.contains(['/', '\\'])
                {
                    return Err(CoreError::InvalidArgument(
                        "nom d'artefact de mise a jour invalide".into(),
                    ));
                }
                let artifact_path = out.join(&manifest.artifact.name);
                winclean_reference::download_https_file(&artifact_url, &artifact_path)?;
                let publisher_thumbprint = resolve_publisher_thumbprint(
                    EMBEDDED_PUBLISHER_THUMBPRINT,
                    publisher_thumbprint,
                )?;
                let verification = winclean_reference::verify_update_artifact(
                    &manifest,
                    &artifact_path,
                    &publisher_thumbprint,
                )?;
                println!("{}", serde_json::to_string_pretty(&verification)?);
                println!("Artefact telecharge : {}", artifact_path.display());
                Ok(())
            }
            UpdateCommands::Install {
                manifest,
                artifact,
                publisher_thumbprint,
                approve,
            } => {
                if !approve {
                    return Err(CoreError::PolicyViolation(
                        "installation de mise a jour refusee : utiliser --approve apres verification"
                            .into(),
                    ));
                }
                let manifest = orch::resolve_local_path(&manifest, "du manifeste")?;
                let artifact = orch::resolve_local_path(&artifact, "de l'artefact")?;
                let manifest = winclean_reference::UpdateManifest::load(&manifest)?;
                let publisher_thumbprint = resolve_publisher_thumbprint(
                    EMBEDDED_PUBLISHER_THUMBPRINT,
                    publisher_thumbprint,
                )?;
                let verification = winclean_reference::verify_update_artifact(
                    &manifest,
                    &artifact,
                    &publisher_thumbprint,
                )?;
                if !artifact
                    .extension()
                    .and_then(|v| v.to_str())
                    .is_some_and(|v| v.eq_ignore_ascii_case("msi"))
                {
                    return Err(CoreError::InvalidArgument(
                        "installation autorisee uniquement pour un fichier MSI".into(),
                    ));
                }
                winclean_reference::install_msi(&artifact)?;
                println!(
                    "Installation du MSI {} {} lancee.",
                    verification.artifact_name, verification.version
                );
                Ok(())
            }
        },
        Commands::Registry { command } => match command {
            RegistryCommands::Audit => {
                let findings = winclean_registry::audit_rules(&winclean_registry::default_rules())?;
                for f in &findings {
                    println!(
                        "{} | {} | {}\\{} | etat: {:?} | attendu: {} | observe: {:?}",
                        f.rule_id,
                        if f.safe_correction {
                            "correction sure"
                        } else {
                            "audit seul"
                        },
                        f.key,
                        f.value_name,
                        f.state,
                        f.expected,
                        f.actual
                    );
                }
                let files = winclean_registry::list_hive_files(std::path::Path::new(
                    &collect_system_info().windows_dir,
                ));
                for h in files {
                    println!(
                        "Ruche {} | {} octets | accessible: {} | systeme: {}",
                        h.name, h.size_bytes, h.accessible, h.protected_system
                    );
                }
                Ok(())
            }
            RegistryCommands::Export { key, out } => {
                let saved = winclean_registry::export_key(&key, &out)?;
                println!("Sauvegarde registre : {}", saved.display());
                Ok(())
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_publisher_thumbprint;

    const THUMBPRINT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    #[test]
    fn embedded_publisher_thumbprint_cannot_be_overridden() {
        let different = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF".to_string();
        assert!(resolve_publisher_thumbprint(Some(THUMBPRINT), Some(different)).is_err());
    }

    #[test]
    fn matching_thumbprint_is_accepted_case_insensitively() {
        let lowercase = THUMBPRINT.to_ascii_lowercase();
        assert_eq!(
            resolve_publisher_thumbprint(Some(THUMBPRINT), Some(lowercase)).unwrap(),
            THUMBPRINT
        );
    }

    #[test]
    fn missing_cli_thumbprint_uses_embedded_anchor() {
        assert_eq!(
            resolve_publisher_thumbprint(Some(THUMBPRINT), None).unwrap(),
            THUMBPRINT
        );
    }

    #[test]
    fn unembedded_thumbprint_must_be_exactly_40_hex_characters() {
        assert!(resolve_publisher_thumbprint(None, Some("not-a-thumbprint".into())).is_err());
        assert_eq!(
            resolve_publisher_thumbprint(None, Some(THUMBPRINT.to_ascii_lowercase())).unwrap(),
            THUMBPRINT
        );
    }
}
