"""Production folder ACL lockdown, service wrappers & native Cython/Nuitka compilation helpers."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union


def generate_windows_lockdown_script(
    target_dir: Union[str, Path],
    *,
    service_account: str = r"NT AUTHORITY\SYSTEM",
    allow_admins: bool = True,
) -> str:
    """Generates a PowerShell script locking down a production folder via NTFS ACLs."""
    resolved = str(Path(target_dir).resolve())
    grants = [f'"{service_account}:(OI)(CI)F"']
    if allow_admins and service_account.upper() != r"BUILTIN\ADMINISTRATORS":
        grants.append(r'"BUILTIN\Administrators:(OI)(CI)F"')

    grant_args = " ".join(f"/grant:r {g}" for g in grants)
    return "\n".join(
        [
            "# TFrenzy Shield Production Folder Lockdown (Windows NTFS ACLs)",
            "# Run in an elevated (Administrator) PowerShell prompt.",
            f'$Target = "{resolved}"',
            "if (-not (Test-Path $Target)) { throw \"Folder not found: $Target\" }",
            f'icacls $Target /inheritance:r {grant_args}',
            'icacls $Target /remove:g "BUILTIN\\Users" "NT AUTHORITY\\Authenticated Users" "Everyone" 2>$null',
            'Write-Output "Locked production folder: $Target (only service account/Admins can browse)"',
        ]
    ) + "\n"


def generate_windows_unlock_script(target_dir: Union[str, Path]) -> str:
    """Generates a PowerShell script restoring standard Users read access for maintenance."""
    resolved = str(Path(target_dir).resolve())
    return "\n".join(
        [
            "# Restore read/execute permissions for maintenance",
            f'$Target = "{resolved}"',
            r'icacls $Target /grant "BUILTIN\Users:(OI)(CI)RX"',
            'icacls $Target /inheritance:e',
            'Write-Output "Unlocked folder: $Target"',
        ]
    ) + "\n"


def generate_linux_lockdown_script(
    target_dir: Union[str, Path],
    *,
    service_user: str = "tfrenzy_app",
    entrypoint_cmd: str = "python3 -m streamlit run app.py --server.port 8501",
) -> str:
    """Generates a POSIX chmod 0700 + hardened systemd unit template for Linux production servers."""
    resolved = str(Path(target_dir).resolve())
    return f"""#!/usr/bin/env bash
set -euo pipefail

PROD_DIR="{resolved}"
SVC_USER="{service_user}"

id -u "$SVC_USER" >/dev/null 2>&1 || sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
sudo chown -R "$SVC_USER:$SVC_USER" "$PROD_DIR"
sudo chmod -R u=rwX,go= "$PROD_DIR"

cat <<'EOF' | sudo tee /etc/systemd/system/tfrenzy-app.service >/dev/null
[Unit]
Description=TFrenzy Shield Protected AI Service
After=network.target

[Service]
Type=simple
User={service_user}
Group={service_user}
WorkingDirectory={resolved}
ExecStart={entrypoint_cmd}
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths={resolved}

[Install]
WantedBy=multi-user.target
EOF

echo "Locked $PROD_DIR (chmod 0700) and wrote /etc/systemd/system/tfrenzy-app.service"
"""


def lock_production_folder(
    target_dir: Union[str, Path],
    *,
    service_account: str = r"NT AUTHORITY\SYSTEM",
    allow_admins: bool = True,
    apply: bool = False,
    script_out_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """
    Generates lockdown scripts for `target_dir` and optionally executes Windows `icacls` lockdown
    when `apply=True`.
    """
    resolved = Path(target_dir).resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target folder does not exist: {resolved}")

    if sys.platform.startswith("win"):
        script_text = generate_windows_lockdown_script(
            resolved,
            service_account=service_account,
            allow_admins=allow_admins,
        )
        default_script = resolved.parent / f"{resolved.name}-lockdown.ps1"
    else:
        script_text = generate_linux_lockdown_script(resolved, service_user=service_account)
        default_script = resolved.parent / f"{resolved.name}-lockdown.sh"

    written_path: Optional[Path] = None
    if script_out_path is not None:
        written_path = Path(script_out_path).resolve()
        written_path.parent.mkdir(parents=True, exist_ok=True)
        written_path.write_text(script_text, encoding="utf-8")
    elif not apply:
        written_path = default_script
        written_path.write_text(script_text, encoding="utf-8")

    applied = False
    command_output = ""
    if apply:
        if not sys.platform.startswith("win"):
            raise RuntimeError("Direct --apply is only supported on Windows; run the generated .sh script with sudo on Linux.")
        grants = [f"{service_account}:(OI)(CI)F"]
        if allow_admins and service_account.upper() != r"BUILTIN\ADMINISTRATORS":
            grants.append(r"BUILTIN\Administrators:(OI)(CI)F")
        cmd = ["icacls", str(resolved), "/inheritance:r"]
        for g in grants:
            cmd.extend(["/grant:r", g])
        res1 = subprocess.run(cmd, check=True, capture_output=True, text=True)
        res2 = subprocess.run(
            [
                "icacls",
                str(resolved),
                "/remove:g",
                r"BUILTIN\Users",
                r"NT AUTHORITY\Authenticated Users",
                "Everyone",
            ],
            capture_output=True,
            text=True,
        )
        command_output = (res1.stdout + "\n" + res2.stdout + "\n" + res2.stderr).strip()
        applied = True

    return {
        "targetDir": str(resolved),
        "platform": sys.platform,
        "applied": applied,
        "scriptPath": str(written_path) if written_path else None,
        "script": script_text,
        "output": command_output,
    }


def check_native_build_capabilities() -> Dict[str, Any]:
    """Checks whether Cython, Nuitka, and a native C compiler are installed for `.pyd`/`.so` builds."""
    has_cython = importlib.util.find_spec("Cython") is not None
    has_nuitka = importlib.util.find_spec("nuitka") is not None
    compilers = {
        name: shutil.which(name)
        for name in ("cl", "gcc", "clang")
        if shutil.which(name) is not None
    }
    ready_cython = has_cython and bool(compilers)
    ready_nuitka = has_nuitka and bool(compilers)

    instructions: List[str] = []
    if not has_cython and not has_nuitka:
        instructions.append("python -m pip install cython setuptools wheel")
    if not compilers:
        if sys.platform.startswith("win"):
            instructions.append(
                "Install Visual Studio Build Tools ('Desktop development with C++') for cl.exe"
            )
        else:
            instructions.append("Install build-essential / gcc")

    return {
        "cythonInstalled": has_cython,
        "nuitkaInstalled": has_nuitka,
        "compilers": compilers,
        "readyForCython": ready_cython,
        "readyForNuitka": ready_nuitka,
        "nextSteps": instructions,
    }


def build_native_shield_extensions(
    out_dir: Union[str, Path],
    *,
    extra_python_files: Sequence[Union[str, Path]] = (),
) -> Dict[str, Any]:
    """
    Compiles `tfrenzy_shield/*.py` (and optional extra `.py` modules) into native `.pyd`/`.so`
    extensions using Cython when available, keeping `__init__.py` cleanly importable.
    """
    caps = check_native_build_capabilities()
    if not caps["readyForCython"]:
        raise RuntimeError(
            "Native Cython compilation requires Cython + a C compiler (cl.exe / gcc). "
            + " | ".join(caps["nextSteps"])
        )

    from Cython.Build import cythonize
    from setuptools import Extension, setup

    pkg_dir = Path(__file__).resolve().parent
    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    target_pkg = out_path / "tfrenzy_shield"
    target_pkg.mkdir(parents=True, exist_ok=True)

    py_sources = [
        p
        for p in pkg_dir.glob("*.py")
        if p.name not in {"__init__.py", "__main__.py"}
    ]
    extensions = [
        Extension(f"tfrenzy_shield.{p.stem}", [str(p)]) for p in py_sources
    ]
    for extra in extra_python_files:
        ep = Path(extra).resolve()
        extensions.append(Extension(ep.stem, [str(ep)]))

    build_tmp = out_path / "_cython_build"
    setup(
        name="tfrenzy_shield_native",
        ext_modules=cythonize(extensions, compiler_directives={"language_level": "3"}),
        script_args=[
            "build_ext",
            "--build-lib",
            str(out_path),
            "--build-temp",
            str(build_tmp),
        ],
    )

    for static_file in ("__init__.py", "__main__.py", "keyring.json", "requirements.txt", "README.md"):
        src = pkg_dir / static_file
        if src.exists():
            shutil.copy2(src, target_pkg / static_file)

    return {
        "ok": True,
        "outDir": str(out_path),
        "compiledCount": len(extensions),
    }
