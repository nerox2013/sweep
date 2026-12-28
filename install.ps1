#Requires -Version 5.1
param(
    [string]$Repo = "nerox2013/sweep",
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\sweep"
)

$ErrorActionPreference = "Stop"

Write-Host "Installation de sweep dans : $InstallDir" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$LocalExe = Join-Path $PSScriptRoot "sweep.exe"
$TargetExe = Join-Path $InstallDir "sweep.exe"

if (Test-Path $LocalExe) {
    Write-Host "Copie de sweep.exe local..." -ForegroundColor Green
    Copy-Item -Force $LocalExe $TargetExe
} else {
    $ReleaseUrl = "https://github.com/$Repo/releases/latest/download/sweep.exe"
    Write-Host "Téléchargement de la dernière version depuis $ReleaseUrl ..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $ReleaseUrl -OutFile $TargetExe -UseBasicParsing
}

# Ajouter $InstallDir au PATH utilisateur si nécessaire
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$Segments = @()
if ($UserPath) {
    $Segments = $UserPath -split ";" | Where-Object { $_ -and $_.Trim() -ne "" }
}

if (-not ($Segments -contains $InstallDir)) {
    $NewPath = ($Segments + $InstallDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "Ajouté au PATH utilisateur : $InstallDir" -ForegroundColor Green
} else {
    Write-Host "Déjà présent dans le PATH utilisateur." -ForegroundColor DarkGray
}

# Mettre à jour la session PowerShell courante immédiatement
if (-not (($env:Path -split ";") -contains $InstallDir)) {
    $env:Path = "$env:Path;$InstallDir"
}

Write-Host ""
Write-Host "Installation terminée ! Tu peux maintenant taper :" -ForegroundColor Green
Write-Host "  sweep            (menu interactif guidé)" -ForegroundColor White
Write-Host "  sweep scan       (analyser ton PC sans rien supprimer)" -ForegroundColor White
Write-Host "  sweep clean -i   (choisir à la carte quoi nettoyer)" -ForegroundColor White
Write-Host ""
Write-Host "Note : si une autre fenêtre de terminal était déjà ouverte, redémarre-la pour recharger le PATH." -ForegroundColor DarkGray
