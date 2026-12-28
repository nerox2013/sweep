use crate::models::Category;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "sweep",
    version,
    about = "Nettoyeur rapide et sûr de fichiers temporaires, caches, artefacts Rust, doublons et gros fichiers pour Windows.",
    long_about = "sweep analyse et nettoie les fichiers inutiles sous Windows.\n\
Par sécurité, `sweep clean` tourne toujours en mode simulation (dry-run) par défaut,\n\
envoie à la corbeille Windows avec `--apply`, ne suit jamais les jonctions NTFS\n\
ni les fichiers OneDrive en ligne uniquement, et ne touche jamais aux cookies ou mots de passe.\n\n\
Astuce : lance simplement `sweep` sans argument pour ouvrir le menu interactif guidé."
)]
pub struct Cli {
    /// Sortie structurée JSON (idéale pour PowerShell et l'automatisation)
    #[arg(long, global = true)]
    pub json: bool,

    /// Chemin alternatif vers config.toml
    #[arg(long, global = true, value_name = "FICHIER")]
    pub config: Option<PathBuf>,

    /// Désactiver les couleurs dans le terminal
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Mode interne utilisé par le pont d'élévation UAC
    #[arg(long, hide = true)]
    pub elevated_worker: bool,

    /// Chemin du plan JSON pour le worker UAC (interne)
    #[arg(long, hide = true)]
    pub plan: Option<PathBuf>,

    /// Chemin du résultat JSON pour le worker UAC (interne)
    #[arg(long, hide = true)]
    pub result: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CategoryArg {
    SystemUser,
    SystemAdmin,
    Dev,
    CargoCache,
    Hygiene,
    Downloads,
    Browsers,
    Apps,
}

impl From<CategoryArg> for Category {
    fn from(arg: CategoryArg) -> Self {
        match arg {
            CategoryArg::SystemUser => Category::SystemUser,
            CategoryArg::SystemAdmin => Category::SystemAdmin,
            CategoryArg::Dev => Category::DevRust,
            CategoryArg::CargoCache => Category::DevRustGlobal,
            CategoryArg::Hygiene => Category::Hygiene,
            CategoryArg::Downloads => Category::Downloads,
            CategoryArg::Browsers => Category::Browsers,
            CategoryArg::Apps => Category::Apps,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Analyser le PC et afficher l'espace récupérable sans rien modifier
    Scan(ScanArgs),
    /// Nettoyer les fichiers détectés (simulation par défaut ; --apply pour exécuter)
    Clean(CleanArgs),
    /// Détecter les fichiers en double (hash BLAKE3) avec sélection manuelle
    Dupes(DupesArgs),
    /// Trouver les plus gros fichiers oubliés
    Large(LargeArgs),
    /// Gérer la configuration (%APPDATA%\sweep\config.toml)
    Config(ConfigArgs),
    /// Consulter l'historique local des nettoyages effectués
    History(HistoryArgs),
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Catégories à scanner (répétable). Par défaut : catégories de config.toml
    #[arg(short, long = "category", value_enum)]
    pub categories: Vec<CategoryArg>,

    /// Scanner toutes les catégories (y compris le cache global Cargo)
    #[arg(long)]
    pub all: bool,

    /// Seuil d'inactivité en jours pour les projets Rust et vieux téléchargements
    #[arg(long)]
    pub days: Option<u64>,

    /// Chemins personnalisés pour les scans dev / hygiène
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Appliquer réellement le nettoyage (envoi à la corbeille Windows par défaut)
    #[arg(long)]
    pub apply: bool,

    /// Supprimer définitivement au lieu d'envoyer à la corbeille (nécessite --apply ou -i)
    #[arg(long)]
    pub permanent: bool,

    /// Mode interactif : cocher/décocher les éléments à nettoyer
    #[arg(short, long)]
    pub interactive: bool,

    /// Catégories à nettoyer (répétable). Par défaut : catégories de config.toml
    #[arg(short, long = "category", value_enum)]
    pub categories: Vec<CategoryArg>,

    /// Inclure toutes les catégories (y compris le cache global Cargo)
    #[arg(long)]
    pub all: bool,

    /// Seuil d'inactivité en jours pour les projets Rust et vieux téléchargements
    #[arg(long)]
    pub days: Option<u64>,

    /// Chemins personnalisés pour les scans dev / hygiène
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DupesArgs {
    /// Taille minimale des fichiers à comparer (ex: 1K, 1M, 10M)
    #[arg(long)]
    pub min_size: Option<String>,

    /// Choisir manuellement les copies à supprimer (aucune pré-sélection)
    #[arg(short, long)]
    pub interactive: bool,

    /// Supprimer définitivement au lieu d'envoyer à la corbeille (en mode -i)
    #[arg(long)]
    pub permanent: bool,

    /// Dossiers à analyser (par défaut : Documents, Téléchargements, Bureau + projets)
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct LargeArgs {
    /// Taille minimale (ex: 100M, 500M, 1G). Par défaut : config.toml (100M)
    #[arg(long)]
    pub min_size: Option<String>,

    /// Nombre maximal de fichiers affichés (défaut : 50, 0 = illimité)
    #[arg(long, default_value_t = 50)]
    pub limit: usize,

    /// Sélectionner interactivement les gros fichiers à nettoyer
    #[arg(short, long)]
    pub interactive: bool,

    /// Supprimer définitivement au lieu d'envoyer à la corbeille (en mode -i)
    #[arg(long)]
    pub permanent: bool,

    /// Dossiers à analyser (par défaut : Documents, Téléchargements, Bureau + projets)
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: Option<ConfigAction>,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Créer ou réinitialiser config.toml avec les valeurs par défaut
    Init {
        /// Écraser le fichier existant
        #[arg(long)]
        force: bool,
    },
    /// Afficher la configuration active
    Show,
    /// Afficher le chemin complet vers config.toml
    Path,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Nombre d'entrées récentes à afficher (défaut : 20, 0 = tout)
    #[arg(short, long, default_value_t = 20)]
    pub limit: usize,
}
