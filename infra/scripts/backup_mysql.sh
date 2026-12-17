#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/backups}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/cybershield_${MYSQL_DATABASE}_${TIMESTAMP}.sql.gz"

mkdir -p "${BACKUP_DIR}"

mysqldump \
  --host="${MYSQL_HOST:-mysql}" \
  --user="${MYSQL_USER:?MYSQL_USER required}" \
  --password="${MYSQL_PASSWORD:?MYSQL_PASSWORD required}" \
  --single-transaction \
  --routines \
  --triggers \
  "${MYSQL_DATABASE:?MYSQL_DATABASE required}" | gzip -c > "${OUT_FILE}"

sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
sha256sum -c "${OUT_FILE}.sha256"
gzip -t "${OUT_FILE}"

find "${BACKUP_DIR}" -name "cybershield_*.sql.gz*" -type f -mtime +"${RETENTION_DAYS}" -delete
echo "Verified backup written to ${OUT_FILE}"
