#!/bin/bash

# =============================================
# SCRIPT D'AUDIT DE SÉCURITÉ DES FICHIERS
# =============================================
# Auteur: Thibault DELEPLACE
# Date: 08/10/2025
# Version: 1.0
# =============================================

# Configuration
LOG_FILE="/var/log/security_audit.log"
CONFIG_FILE="/etc/security_audit.conf"
BACKUP_DIR="/var/backups/security_audit"
TIMESTAMP=$(date '+%Y%m%d_%H%M%S')
CURRENT_USER=$(whoami)

# Liste de contrôle par défaut (format: chemin;permissions;propriétaire;groupe)
declare -A DEFAULT_AUDIT_LIST=(
    ["/etc/passwd"]="644;root;root"
    ["/etc/shadow"]="640;root;shadow"
    ["/etc/gshadow"]="640;root;shadow"
    ["/etc/group"]="644;root;root"
    ["/etc/sudoers"]="440;root;root"
    ["/etc/ssh/sshd_config"]="600;root;root"
    ["/etc/crontab"]="644;root;root"
    ["/etc/hosts"]="644;root;root"
    ["/root/.ssh/authorized_keys"]="600;root;root"
    ["/etc/hostname"]="644;root;root"
    ["/etc/resolv.conf"]="644;root;root"
    ["/etc/login.defs"]="644;root;root"
    ["/etc/securetty"]="600;root;root"
)

# Couleurs pour l'affichage
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Initialisation
declare -A AUDIT_LIST
ISSUES_FOUND=0
FIX_MODE=false
VERBOSE=false

# =============================================
# FONCTIONS UTILITAIRES
# =============================================

# Fonction d'affichage avec couleur
print_status() {
    local color=$1
    local message=$2
    echo -e "${color}[*] ${message}${NC}"
}

# Fonction de journalisation détaillée
log_issue() {
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    local severity=$1
    local message=$2
    local file=$3
    local current=$4
    local expected=$5
    
    echo "[$timestamp] [$(hostname)] [$severity] $message: $file (Current: $current, Expected: $expected)" >> "$LOG_FILE"
    
    if [ "$VERBOSE" = true ] || [ "$severity" = "CRITICAL" ] || [ "$severity" = "ERROR" ]; then
        case $severity in
            "INFO") color=$BLUE ;;
            "WARNING") color=$YELLOW ;;
            "ERROR") color=$RED ;;
            "CRITICAL") color=$RED ;;
            *) color=$NC ;;
        esac
        echo -e "${color}[$timestamp] $message: $file${NC}"
    fi
}

# Vérification des privilèges root
check_root_privileges() {
    if [ "$EUID" -ne 0 ]; then
        echo -e "${RED}Erreur: Cette opération nécessite des privilèges root.${NC}"
        exit 1
    fi
}

# Chargement de la configuration
load_config() {
    if [ -f "$CONFIG_FILE" ]; then
        print_status $BLUE "Chargement de la configuration depuis $CONFIG_FILE"
        while IFS= read -r line; do
            # Ignorer les commentaires et lignes vides
            [[ "$line" =~ ^# ]] || [[ -z "$line" ]] && continue
            
            # Extraire le chemin et les paramètres
            local file_path=$(echo "$line" | cut -d';' -f1)
            local params=$(echo "$line" | cut -d';' -f2-)
            
            AUDIT_LIST["$file_path"]="$params"
        done < "$CONFIG_FILE"
    else
        print_status $YELLOW "Fichier de configuration non trouvé, utilisation des valeurs par défaut"
        for key in "${!DEFAULT_AUDIT_LIST[@]}"; do
            AUDIT_LIST["$key"]="${DEFAULT_AUDIT_LIST[$key]}"
        done
        # Créer le fichier de configuration
        create_config_file
    fi
}

# Création du fichier de configuration
create_config_file() {
    print_status $BLUE "Création du fichier de configuration $CONFIG_FILE"
    check_root_privileges
    
    echo "# Configuration de l'audit de sécurité" > "$CONFIG_FILE"
    echo "# Format: chemin_du_fichier;permissions;propriétaire;groupe" >> "$CONFIG_FILE"
    echo "#" >> "$CONFIG_FILE"
    
    for file in "${!DEFAULT_AUDIT_LIST[@]}"; do
        echo "$file;${DEFAULT_AUDIT_LIST[$file]}" >> "$CONFIG_FILE"
    done
    
    chmod 600 "$CONFIG_FILE"
    log_issue "INFO" "Fichier de configuration créé" "$CONFIG_FILE" "N/A" "600"
}

# Sauvegarde des modifications
backup_file() {
    local file=$1
    local backup_path="$BACKUP_DIR/$(basename "$file").$TIMESTAMP.bak"
    
    if [ ! -d "$BACKUP_DIR" ]; then
        mkdir -p "$BACKUP_DIR"
        chmod 700 "$BACKUP_DIR"
    fi
    
    cp -p "$file" "$backup_path"
    log_issue "INFO" "Sauvegarde créée" "$file" "N/A" "$backup_path"
}

# =============================================
# FONCTIONS DE VÉRIFICATION
# =============================================

# Vérification des permissions
check_permissions() {
    local file=$1
    local expected_perm=$2
    
    if [ ! -e "$file" ]; then
        log_issue "WARNING" "Fichier non trouvé" "$file" "N/A" "N/A"
        return 1
    fi
    
    local current_perm=$(stat -c "%a" "$file" 2>/dev/null)
    
    if [ "$current_perm" != "$expected_perm" ]; then
        log_issue "ERROR" "Permissions incorrectes" "$file" "$current_perm" "$expected_perm"
        return 1
    else
        if [ "$VERBOSE" = true ]; then
            log_issue "INFO" "Permissions OK" "$file" "$current_perm" "$expected_perm"
        fi
        return 0
    fi
}

# Vérification du propriétaire et groupe
check_ownership() {
    local file=$1
    local expected_owner=$2
    local expected_group=$3
    
    if [ ! -e "$file" ]; then
        return 1
    fi
    
    local current_owner=$(stat -c "%U" "$file" 2>/dev/null)
    local current_group=$(stat -c "%G" "$file" 2>/dev/null)
    
    if [ "$current_owner" != "$expected_owner" ] || [ "$current_group" != "$expected_group" ]; then
        log_issue "ERROR" "Propriétaire/groupe incorrect" "$file" "$current_owner:$current_group" "$expected_owner:$expected_group"
        return 1
    else
        if [ "$VERBOSE" = true ]; then
            log_issue "INFO" "Propriétaire/groupe OK" "$file" "$current_owner:$current_group" "$expected_owner:$expected_group"
        fi
        return 0
    fi
}

# Vérification de l'immutabilité
check_immutability() {
    local file=$1
    
    if [ ! -e "$file" ]; then
        return 1
    fi
    
    local attributes=$(lsattr "$file" 2>/dev/null | cut -d ' ' -f 1)
    
    if echo "$attributes" | grep -q "i"; then
        log_issue "WARNING" "Fichier immuable" "$file" "Immutable" "Mutable"
        return 1
    fi
    
    return 0
}

# Vérification du contenu pour /etc/passwd
check_passwd_content() {
    local file=$1
    
    if [ "$file" = "/etc/passwd" ]; then
        local issues=0
        while IFS=: read -r user pass uid gid gecos home shell; do
            if [ "$pass" != "x" ] && [ -n "$pass" ]; then
                log_issue "CRITICAL" "Mot de passe en clair dans /etc/passwd" "$user" "Password set" "x"
                issues=$((issues+1))
            fi
        done < "$file"
        
        if [ $issues -gt 0 ]; then
            return 1
        fi
    fi
    
    return 0
}

# =============================================
# FONCTIONS DE CORRECTION
# =============================================

# Correction des permissions
fix_permissions() {
    local file=$1
    local expected_perm=$2
    local expected_owner=$3
    local expected_group=$4
    
    # Vérifier si le fichier existe
    if [ ! -e "$file" ]; then
        log_issue "ERROR" "Impossible de corriger - fichier non trouvé" "$file" "N/A" "N/A"
        return 1
    fi
    
    # Créer une sauvegarde avant modification
    backup_file "$file"
    
    # Corriger les permissions
    if ! check_permissions "$file" "$expected_perm"; then
        chmod "$expected_perm" "$file" 2>/dev/null
        if [ $? -eq 0 ]; then
            log_issue "INFO" "Permissions corrigées" "$file" "N/A" "$expected_perm"
        else
            log_issue "ERROR" "Échec correction permissions" "$file" "N/A" "$expected_perm"
            return 1
        fi
    fi
    
    # Corriger le propriétaire et groupe
    if ! check_ownership "$file" "$expected_owner" "$expected_group"; then
        chown "$expected_owner:$expected_group" "$file" 2>/dev/null
        if [ $? -eq 0 ]; then
            log_issue "INFO" "Propriétaire/groupe corrigés" "$file" "N/A" "$expected_owner:$expected_group"
        else
            log_issue "ERROR" "Échec correction propriétaire/groupe" "$file" "N/A" "$expected_owner:$expected_group"
            return 1
        fi
    fi
    
    return 0
}

# =============================================
# FONCTION PRINCIPALE D'AUDIT
# =============================================

audit_files() {
    local fix_mode=$1
    local issues=0
    
    print_status $BLUE "Début de l'audit de sécurité"
    echo "=============================================" >> "$LOG_FILE"
    log_issue "INFO" "Début de l'audit" "SYSTEM" "$CURRENT_USER" "N/A"
    
    for file in "${!AUDIT_LIST[@]}"; do
        IFS=';' read -r expected_perm expected_owner expected_group <<< "${AUDIT_LIST[$file]}"
        
        print_status $BLUE "Vérification de $file"
        
        # Effectuer les vérifications
        check_permissions "$file" "$expected_perm" || issues=$((issues+1))
        check_ownership "$file" "$expected_owner" "$expected_group" || issues=$((issues+1))
        check_immutability "$file" || issues=$((issues+1))
        check_passwd_content "$file" || issues=$((issues+1))
        
        # Corriger si en mode fix
        if [ "$fix_mode" = true ] && [ $issues -gt 0 ]; then
            print_status $YELLOW "Tentative de correction de $file"
            fix_permissions "$file" "$expected_perm" "$expected_owner" "$expected_group"
        fi
    done
    
    log_issue "INFO" "Fin de l'audit" "SYSTEM" "$issues problèmes" "N/A"
    echo "=============================================" >> "$LOG_FILE"
    
    return $issues
}

# =============================================
# FONCTION D'AFFICHAGE DE L'USAGE
# =============================================

show_usage() {
    echo -e "${GREEN}Usage: $0 [OPTIONS]${NC}"
    echo "Audit et correction des permissions des fichiers critiques du système."
    echo ""
    echo "Options:"
    echo "  -f, --fix      Corriger automatiquement les problèmes détectés"
    echo "  -v, --verbose  Mode verbeux (affiche tous les détails)"
    echo "  -c, --config   Afficher la configuration actuelle"
    echo "  -l, --log      Afficher le contenu du fichier de log"
    echo "  -h, --help     Afficher cette aide"
    echo ""
    echo "Exemples:"
    echo "  $0              # Audit simple (lecture seule)"
    echo "  $0 -v           # Audit détaillé"
    echo "  sudo $0 --fix   # Audit et correction automatique"
}

show_config() {
    echo -e "${GREEN}Configuration de l'audit:${NC}"
    echo "Fichier de configuration: $CONFIG_FILE"
    echo "Fichier de log: $LOG_FILE"
    echo "Répertoire de backup: $BACKUP_DIR"
    echo ""
    echo -e "${GREEN}Liste des fichiers audités:${NC}"
    printf "%-30s %-10s %-15s %-15s\n" "Fichier" "Permissions" "Propriétaire" "Groupe"
    echo "----------------------------------------------------------------"
    
    for file in "${!AUDIT_LIST[@]}"; do
        IFS=';' read -r perm owner group <<< "${AUDIT_LIST[$file]}"
        printf "%-30s %-10s %-15s %-15s\n" "$file" "$perm" "$owner" "$group"
    done
}

show_log() {
    if [ -f "$LOG_FILE" ]; then
        echo -e "${GREEN}Contenu du fichier de log:${NC}"
        tail -20 "$LOG_FILE"
    else
        echo -e "${RED}Fichier de log non trouvé: $LOG_FILE${NC}"
    fi
}

# =============================================
# POINT D'ENTRÉE PRINCIPAL
# =============================================

main() {
    # Vérifier les arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            -f|--fix)
                FIX_MODE=true
                shift
                ;;
            -v|--verbose)
                VERBOSE=true
                shift
                ;;
            -c|--config)
                show_config
                exit 0
                ;;
            -l|--log)
                show_log
                exit 0
                ;;
            -h|--help)
                show_usage
                exit 0
                ;;
            *)
                echo -e "${RED}Option inconnue: $1${NC}"
                show_usage
                exit 1
                ;;
        esac
    done
    
    # Vérifier les privilèges root pour le mode correction
    if [ "$FIX_MODE" = true ] && [ "$EUID" -ne 0 ]; then
        echo -e "${RED}Le mode correction nécessite des privilèges root.${NC}"
        echo "Utilisez: sudo $0 --fix"
        exit 1
    fi
    
    # Initialiser le fichier de log
    touch "$LOG_FILE"
    chmod 600 "$LOG_FILE"
    
    # Charger la configuration
    load_config
    
    # Lancer l'audit
    audit_files "$FIX_MODE"
    local issues=$?
    
    # Résumé de l'audit
    echo ""
    echo -e "${GREEN}=== RÉSUMÉ DE L'AUDIT ===${NC}"
    echo "Fichiers audités: ${#AUDIT_LIST[@]}"
    echo "Problèmes détectés: $issues"
    echo "Fichier de log: $LOG_FILE"
    
    if [ $issues -eq 0 ]; then
        echo -e "${GREEN}Aucun problème de sécurité détecté.${NC}"
    else
        if [ "$FIX_MODE" = true ]; then
            echo -e "${YELLOW}Les problèmes détectés ont été corrigés.${NC}"
        else
            echo -e "${YELLOW}Utilisez 'sudo $0 --fix' pour corriger automatiquement.${NC}"
        fi
    fi
}

# Exécuter le script
main "$@"
