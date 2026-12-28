# sweep

**`sweep`** est un nettoyeur rapide et sûr de fichiers temporaires, caches, artefacts Rust, doublons et gros fichiers, écrit en Rust pour **Windows**.

## Sécurité avant tout
- **Simulation par défaut (`dry-run`)** : `sweep clean` n'efface rien sans `--apply` (ou `-i`).
- **Corbeille Windows par défaut** : tout est envoyé à la corbeille, sauf si tu passes explicitement `--permanent`.
- **Navigateurs protégés** : seuls les dossiers de **cache pur** sont ciblés (`Cache`, `Code Cache`, `GPUCache`, `cache2`). Jamais les cookies, sessions, mots de passe, favoris ou historiques.
- **Spécificités NTFS & OneDrive** :
  - Ne suit jamais les liens symboliques ni les jonctions NTFS (`FILE_ATTRIBUTE_REPARSE_POINT`).
  - Ignore les fichiers OneDrive en ligne uniquement (`OFFLINE` / `RECALL_ON_DATA_ACCESS`) pour éviter tout téléchargement involontaire.
  - Ignore proprement les fichiers verrouillés par une application ouverte avec un compteur en fin de run.
- **Élévation UAC transparente** : si des zones système (`C:\Windows\Temp`, `SoftwareDistribution\Download`, WER système) sont sélectionnées, `sweep` demande l'élévation UAC automatiquement via un worker dédié et affiche le rapport directement dans ton terminal initial.

## Installation sur Windows

### Option 1 — Installeur graphique Windows `.exe` (le plus simple)
Télécharge **`sweep-0.1.1-setup.exe`** depuis la page [**Releases GitHub**](https://github.com/nerox2013/sweep/releases/latest) et double-clique dessus.
L'assistant installe `sweep.exe`, l'ajoute automatiquement à ton `PATH`, crée les raccourcis du menu Démarrer et ajoute un désinstalleur propre dans *Paramètres → Applications*.

### Option 2 — En une ligne PowerShell
```powershell
irm https://raw.githubusercontent.com/nerox2013/sweep/main/install.ps1 | iex
```

### Option 3 — Compilation locale sur Windows
```powershell
cargo build --release
Copy-Item target\release\sweep.exe .
.\install.ps1
```

## Utilisation

Lance simplement **`sweep`** (dans le terminal ou en **double-cliquant** sur `sweep.exe`) pour ouvrir le **menu interactif guidé**, ou utilise les sous-commandes directement :

```powershell
# Analyser le PC sans rien modifier
sweep scan

# Simuler un nettoyage (dry-run par défaut)
sweep clean

# Choisir à la carte quoi nettoyer (cases à cocher + corbeille)
sweep clean -i

# Nettoyer directement vers la corbeille Windows
sweep clean --apply

# Nettoyer uniquement les projets Rust inactifs (> 30 jours) et les caches navigateurs
sweep clean -c dev -c browsers --apply

# Suppression définitive explicite (sans corbeille)
sweep clean --apply --permanent

# Détecter les doublons (BLAKE3) et choisir manuellement les copies à supprimer
sweep dupes
sweep dupes -i

# Lister les gros fichiers (≥ 100 Mo par défaut)
sweep large
sweep large --min-size 500M -i

# Consulter l'historique local des nettoyages
sweep history

# Voir ou réinitialiser la configuration
sweep config show
sweep config path
sweep config init --force

# Sortie JSON pour scripts PowerShell / automatisation
sweep scan --json
```

## Configuration (`%APPDATA%\sweep\config.toml`)

Créée automatiquement au premier lancement :

```toml
project_dirs = ["C:\\Users\\Toi\\Projects"]
inactivity_days = 30
large_file_min_mb = 100
dupes_min_bytes = 1024
exclusions = ["**/important/**", "**/.git/**", "**/*.kdbx"]
default_categories = [
    "system_user",
    "system_admin",
    "dev_rust",
    "hygiene",
    "downloads",
    "browsers",
    "apps",
]
auto_elevate = true
```

L'historique des nettoyages est enregistré localement dans `%LOCALAPPDATA%\sweep\history.jsonl`.

## Licence

MIT
