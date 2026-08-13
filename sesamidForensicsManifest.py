# ==========================================================================
# SesamID Engine: ForensicsManifest unified manifest signing tool for Python
# Copyright (c) 2010-2026 by Gunther Voet (GoWildchild) All Rights Reserved. 
#
# Released under strict Non-Commercial Open-Source License terms.
# ==========================================================================
# v0.8
#
#!/usr/bin/env python3
import os
import sys
import hashlib
import argparse
from datetime import datetime

def parse_args():
    parser = argparse.ArgumentParser(description="SesamID:Forensics:Manifest for Python v0.8 (Dashboard Core)")
    parser.add_argument('files', nargs='*', help='Target paths to data files or a .manifest file')
    parser.add_argument('--default-action', choices=['y', 'n', 'm'], default='m', help='Default action loop choice')
    parser.add_argument('--auto', action='store_true', help='Execute default action automatically without asking')
    parser.add_argument('--silent', action='store_true', help='Suppress all screen text output blocks entirely')
    parser.add_argument('--deny-on-fail', action='store_true', help='Revoke access privileges and quarantine bad files')
    return parser.parse_args()

def calculate_sha256(filepath):
    # Reads in binary mode to ensure Linux text encodings don't change the hash string
    hasher = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            hasher.update(chunk)
    return hasher.hexdigest().lower()

def main():
    args = parse_args()
    if not args.files:
        print("======================================================================")
        print(" SesamID:Forensics:Manifest for Linux/Python v0.8 by Gunther Voet     ")
        print("======================================================================")
        print("Error: No file parameters provided. Run with --help for documentation.")
        sys.exit(1)

    # Resolve target directory based on the first selected file asset
    first_target = os.path.abspath(args.files[0])
    current_dir = os.path.dirname(first_target)

    if first_target.endswith('.manifest'):
        manifest_path = first_target
        base_name = os.path.basename(manifest_path)[:-9]
        if base_name.endswith('_multiple_files'):
            search_prefix = base_name.replace('_multiple_files', '')
            targets = [os.path.join(current_dir, f) for f in os.listdir(current_dir) if f.startswith(search_prefix) and not f.endswith('.manifest')]
        else:
            targets = [os.path.join(current_dir, f) for f in os.listdir(current_dir) if os.path.splitext(f)[0] == base_name and not f.endswith('.manifest')]
    else:
        targets = [os.path.abspath(f) for f in args.files if not f.endswith('.manifest')]
        first_base = os.path.splitext(os.path.basename(targets[0]))[0]
        if len(targets) == 1:
            manifest_path = os.path.join(current_dir, f"{first_base}.manifest")
        else:
            manifest_path = os.path.join(current_dir, f"{first_base}_multiple_files.manifest")

    hashes_match = True
    manifest_data = {}

    if os.path.exists(manifest_path):
        if not args.silent: print(f"[*] Manifest detected. Verifying data..")

        with open(manifest_path, 'r', encoding='utf-8') as f:
            for line in f:
                if '|' in line:
                    parts = [p.strip() for p in line.split('|')]
                    if len(parts) == 3:
                        manifest_data[parts[2]] = {'hash': parts[0], 'size': int(parts[1])}

        for target in targets:
            filename = os.path.basename(target)
            if filename in manifest_data:
                current_hash = calculate_sha256(target)
                expected_hash = manifest_data[filename]['hash']

                if current_hash == expected_hash:
                    if not args.silent: print(f"[ OK ]   | {filename}")
                else:
                    if not args.silent: print(f"[FAILED] | {filename} (HASH MISMATCH!)")
                    hashes_match = False

                    if args.deny_on_fail:
                        # LINUX DENY-ON-FAIL: Remove read/write/execute (chmod 0000) and move file
                        if not args.silent: print(f"[!] QUARANTINE: Restricting system exposure to: {filename}")
                        os.chmod(target, 0o000)
                        os.rename(target, target + ".QUARANTINE")

        if hashes_match and len(manifest_data) > 0:
            if not args.silent: print("\n[+] VERIFICATION SUCCESSFUL: Document verification chain pure.")
            sys.exit(0)
        else:
            if args.deny_on_fail: sys.exit(1)
            while True:
                if args.auto: choice = args.default_action
                else:
                    try:
                        choice = input("\nOverwrite manifest file? (y/n/m): ").strip().lower()
                    except EOFError: choice = args.default_action
                    if not choice: choice = args.default_action

                if choice == 'm':
                    if not args.silent:
                        with open(manifest_path, 'r', encoding='utf-8') as f: print(f.read())
                    if args.auto: sys.exit(1)
                    continue
                elif choice == 'n': sys.exit(0)
                elif choice == 'y': break

    # FRESH STRUCTURAL COMPILATION MODULE
    with open(manifest_path, 'w', encoding='utf-8') as f:
        f.write(f"# Generated by SesamID:Forensic:Manifest v0.8 for Linux/Python\n")
        f.write(f"# Timestamp: {datetime.now().isoformat()}\n")
        f.write(f"====================================================================\n")
        for target in targets:
            if os.path.isdir(target) or target.endswith('.manifest'): continue
            file_hash = calculate_sha256(target)
            file_size = os.path.getsize(target)
            f.write(f"{file_hash} | {file_size} | {os.path.basename(target)}\n")
            if not args.silent: print(f"[SEALED] | {os.path.basename(target)}")

if __name__ == '__main__':
    main()
