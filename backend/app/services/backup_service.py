"""Database backup creation, SHA-256 integrity verification, retention, and isolated restore."""

import gzip
import hashlib
import hmac
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_backup_integrity(backup_file: Path, expected_sha256: str) -> bool:
    """Verify backup file exists, matches expected SHA-256, and is valid gzip."""
    if not backup_file.exists() or not backup_file.is_file():
        return False
    actual = compute_file_sha256(backup_file)
    if not hmac.compare_digest(actual.lower(), expected_sha256.strip().lower()):
        return False
    try:
        with gzip.open(backup_file, "rb") as gz:
            while gz.read(65536):
                pass
        return True
    except (OSError, EOFError):
        return False


def create_verified_sqlite_backup(
    source_db_path: Path, backup_dir: Path, retention_count: int = 7
) -> dict[str, Any]:
    """Create a compressed SQLite backup, verify its SHA-256, and enforce retention."""
    if not source_db_path.exists():
        raise FileNotFoundError(f"Source database not found: {source_db_path}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_tmp = backup_dir / f"cybershield_{ts}.db"
    gz_path = backup_dir / f"cybershield_{ts}.db.gz"

    src_conn = sqlite3.connect(str(source_db_path))
    dst_conn = sqlite3.connect(str(raw_tmp))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    with raw_tmp.open("rb") as f_in, gzip.open(gz_path, "wb") as f_out:
        shutil.copyfileobj(f_in, f_out)
    raw_tmp.unlink(missing_ok=True)

    sha256 = compute_file_sha256(gz_path)
    if not verify_backup_integrity(gz_path, sha256):
        gz_path.unlink(missing_ok=True)
        raise RuntimeError("Backup verification failed immediately after creation")

    sha_file = backup_dir / f"{gz_path.name}.sha256"
    sha_file.write_text(f"{sha256}  {gz_path.name}\n", encoding="utf-8")

    # Enforce retention
    archives = sorted(backup_dir.glob("cybershield_*.db.gz"), key=lambda p: p.stat().st_mtime)
    pruned = 0
    while len(archives) > max(1, retention_count):
        oldest = archives.pop(0)
        oldest.unlink(missing_ok=True)
        (backup_dir / f"{oldest.name}.sha256").unlink(missing_ok=True)
        pruned += 1

    return {
        "backup_file": str(gz_path),
        "sha256": sha256,
        "size_bytes": gz_path.stat().st_size,
        "verified": True,
        "pruned_count": pruned,
    }


def restore_verified_sqlite_backup(
    backup_file: Path, expected_sha256: str, target_db_path: Path
) -> dict[str, Any]:
    """Verify backup integrity and restore into an isolated target SQLite database."""
    if not verify_backup_integrity(backup_file, expected_sha256):
        raise ValueError("Backup integrity verification failed; aborting restore")

    target_db_path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(backup_file, "rb") as f_in, target_db_path.open("wb") as f_out:
        shutil.copyfileobj(f_in, f_out)

    conn = sqlite3.connect(str(target_db_path))
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"Restored DB failed PRAGMA integrity_check: {integrity}")
        tables = [
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        ]
    finally:
        conn.close()

    return {
        "restored_to": str(target_db_path),
        "integrity_check": integrity,
        "table_count": len(tables),
    }
