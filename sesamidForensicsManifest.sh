# ==========================================================================
# SesamID Engine: ForensicsManifest unified manifest signing tool for Bash
# Copyright (c) 2002-2026 by Gunther Voet (GoWildchild) All Rights Reserved. 
# Released under strict Non-Commercial Open-Source License terms.
# ==========================================================================
#  v0.8
#
#!/usr/bin/env bash

# 1. DEFAULT VARIABLE ASSIGNMENTS
DEFAULT_ACTION="m"
AUTO_MODE=false
SILENT_MODE=false
DENY_ON_FAIL=false
SELECTED_PATHS=()
VERSION="0.8"
PLATFORM="Linux/Bash"

# 2. HELP MENU AND PARAMETER PARSER
print_help() {
    echo "======================================================================"
    echo "SesamID:Forensics:Manifest for Linux/Bash v0.8 by Gunther Voet        "
    echo "======================================================================"
    echo "USAGE MANUAL & COMMAND LINE OPTIONS:"
    echo "  --default-action=Y/N/M   Fallback choice for existing manifests. (Default = M)"
    echo "  --auto                   Bypasses questions. Applies default action automatically."
    echo "  --silent                 Suppresses all console screen text outputs entirely."
    echo "  --deny-on-fail           Quarantines files and revokes privileges if validation fails."
    echo ""
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --default-action=*) DEFAULT_ACTION="${1#*=}"; shift ;;
        --auto) AUTO_MODE=true; shift ;;
        --silent) SILENT_MODE=true; shift ;;
        --deny-on-fail) DENY_ON_FAIL=true; shift ;;
        --help) print_help ;;
        -*) echo "Unknown option: $1" >&2; exit 1 ;;
        *) SELECTED_PATHS+=("$1"); shift ;;
    esac
done

if [[ ${#SELECTED_PATHS[@]} -eq 0 ]]; then
    echo "======================================================================"
    echo "SesamID:Forensics:Manifest for Linux/Bash v0.8 by Gunther Voet        "
    echo "======================================================================"
    echo "Error in SesamID:Forensics:Manifest for Linux: No file parameters provided. Run with --help for options." >&2
    exit 1
fi

# Convert default action to lowercase for uniform checks
DEFAULT_ACTION=$(echo "$DEFAULT_ACTION" | tr '[:upper:]' '[:lower:]')

# Helper function to print text only if --silent is not used
out_log() {
    if [ "$SILENT_MODE" = false ]; then echo -e "$1"; fi
}

# 3. PATH RESOLUTION LAYER
FIRST_TARGET=$(readlink -f "${SELECTED_PATHS[0]}")
CURRENT_DIR=$(dirname "$FIRST_TARGET")
FIRST_EXTENSION="${FIRST_TARGET##*.}"

if [ "$FIRST_EXTENSION" = "manifest" ]; then
    MANIFEST_FULL_PATH="$FIRST_TARGET"
    BASE_NAME=$(basename "$MANIFEST_FULL_PATH" .manifest)
    TARGET_FILES=()

    if [[ "$BASE_NAME" == *_multiple_files ]]; then
        SEARCH_PREFIX="${BASE_NAME%_multiple_files}"
        while IFS= read -r -d '' file; do
            TARGET_FILES+=("$file")
        done < <(find "$CURRENT_DIR" -maxdepth 1 -type f -name "${SEARCH_PREFIX}*" ! -name "*.manifest" -print0)
    else
        while IFS= read -r -d '' file; do
            TARGET_FILES+=("$file")
        done < <(find "$CURRENT_DIR" -maxdepth 1 -type f ! -name "*.manifest" -print0)
        # Filter down to matching basenames
        TEMP_FILES=("${TARGET_FILES[@]}")
        TARGET_FILES=()
        for f in "${TEMP_FILES[@]}"; do
            if [[ "$(basename "$f" .${f##*.})" == "$BASE_NAME" ]]; then
                TARGET_FILES+=("$f")
            fi
        done
    fi
else
    TARGET_FILES=()
    for path in "${SELECTED_PATHS[@]}"; do
        if [ -f "$path" ] && [[ "$path" != *.manifest ]]; then
            TARGET_FILES+=($(readlink -f "$path"))
        fi
    done

    FIRST_BASE_NAME=$(basename "${TARGET_FILES[0]}")
    FIRST_BASE_NO_EXT="${FIRST_BASE_NAME%.*}"

    if [ ${#TARGET_FILES[@]} -eq 1 ]; then
        MANIFEST_FULL_PATH="$CURRENT_DIR/$FIRST_BASE_NO_EXT.manifest"
    else
        MANIFEST_FULL_PATH="$CURRENT_DIR/${FIRST_BASE_NO_EXT}_multiple_files.manifest"
    fi
fi

out_log "======================================================================"
out_log "          FORENSIC INTEGRITY AGENT & VARIABLE SEALER                  "
out_log "======================================================================"
out_log "Target Manifest: $(basename "$MANIFEST_FULL_PATH")"

# 4. VERIFICATION PASS MODULE (Runs if manifest exists)
HASHES_MATCH=true

if [ -f "$MANIFEST_FULL_PATH" ]; then
    out_log "[*] Manifest file detected. Initiating verification pass..."
    out_log "----------------------------------------------------------------------"
    out_log "STATUS   | FILE NAME"
    out_log "----------------------------------------------------------------------"

    for target in "${TARGET_FILES[@]}"; do
        FILENAME=$(basename "$target")

        # Search for file inside the manifest layout lines
        MANIFEST_ROW=$(grep -F "| $FILENAME" "$MANIFEST_FULL_PATH")

        if [ -n "$MANIFEST_ROW" ]; then
            EXPECTED_HASH=$(echo "$MANIFEST_ROW" | cut -d'|' -f1 | tr -d ' ')
            CURRENT_HASH=$(sha256sum "$target" | cut -d' ' -f1 | tr -d ' ' | tr '[:upper:]' '[:lower:]')

            if [ "$CURRENT_HASH" = "$EXPECTED_HASH" ]; then
                out_log "\e[32m[ OK ]\e[0m   | $FILENAME"
            else
                out_log "\e[31m[FAILED]\e[0m | $FILENAME (HASH MISMATCH!)"
                HASHES_MATCH=false

                # EXECUTE BASH DENY-ON-FAIL QUARANTINE
                if [ "$DENY_ON_FAIL" = true ]; then
                    out_log "[!] DENY-ON-FAIL: Stripping access rules for: $FILENAME"
                    chmod 0000 "$target" # Revokes all read, write, and execute privileges instantly
                    mv "$target" "$target.QUARANTINE"
                fi
            fi
        else
            out_log "\e[33m[WARN]\e[0m   | $FILENAME (NOT FOUND IN MANIFEST)"
            HASHES_MATCH=false
        fi
    done
    out_log "----------------------------------------------------------------------"

    if [ "$HASHES_MATCH" = true ]; then
        out_log "\n\e[32m[+] VERIFICATION SUCCESSFUL: Evidence package signature is pure.\e[0m"
        exit 0
    else
        out_log "\n\e[31m[!]  WARNING: Local folder signatures differ from the manifest file!\e[0m"
        if [ "$DENY_ON_FAIL" = true ]; then
            out_log "[!] Package isolation completed. Hard lockdown enforced."
            exit 1
        fi

        while true; do
            if [ "$AUTO_MODE" = true ]; then
                CHOICE="$DEFAULT_ACTION"
            else
                read -p "Overwrite manifest file? (y = Yes / n = No / [m] = View Manifest): " CHOICE
                if [ -z "$CHOICE" ]; then CHOICE="$DEFAULT_ACTION"; fi
            fi
            CHOICE=$(echo "$CHOICE" | tr '[:upper:]' '[:lower:]')

            if [ "$CHOICE" = "m" ]; then
                if [ "$SILENT_MODE" = false ]; then
                    out_log "\n--- UNEDITED HISTORICAL MANIFEST CONTENTS ---"
                    cat "$MANIFEST_FULL_PATH"
                    out_log "----------------------------------------------\n"
                fi
                if [ "$AUTO_MODE" = true ]; then exit 1; fi
                continue
            elif [ "$CHOICE" = "n" ]; then
                out_log "\n[SAFEGUARD] Operation canceled. Baseline files remain untouched."
                exit 0
            elif [ "$CHOICE" = "y" ]; then
                break
            fi
        done
    fi
fi

# 5. FRESH SEALING PASSTHROUGH MODULE (Runs if missing or if Overwrite is confirmed)
out_log "[*] Compiling clean cryptographic manifest block..."
echo "# Automatically Generated via SesamID:Forensics:Manifest for Linux/Bash" > "$MANIFEST_FULL_PATH"
echo "# Timestamp (UTC): $(date -uIs)" >> "$MANIFEST_FULL_PATH"
echo "# Layout Format: SHA256_HASH | FILE_SIZE_BYTES | FILE_NAME" >> "$MANIFEST_FULL_PATH"
echo "====================================================================" >> "$MANIFEST_FULL_PATH"

for target in "${TARGET_FILES[@]}"; do
    if [ -f "$target" ] && [[ "$target" != *.manifest ]]; then
        FILE_HASH=$(sha256sum "$target" | cut -d' ' -f1 | tr '[:upper:]' '[:lower:]')
        FILE_SIZE=$(stat -c%s "$target" 2>/dev/null || stat -f%z "$target")
        FILE_NAME=$(basename "$target")

        echo "$FILE_HASH | $FILE_SIZE | $FILE_NAME" >> "$MANIFEST_FULL_PATH"
        out_log "\e[32m[SEALED]\e[0m | $FILE_NAME"
    fi
done

out_log "\n[+] Unified manifest file successfully logged: $MANIFEST_FULL_PATH"
