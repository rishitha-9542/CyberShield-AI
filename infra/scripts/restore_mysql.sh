#!/usr/bin/env bash
set -euo pipefail

BACKUP_FILE="${1:?Usage: restore_mysql.sh <backup.sql.gz>}"
SHA_FILE="${BACKUP_FILE}.sha256"

if [[ ! -f "${BACKUP_FILE}" || ! -f "${SHA_FILE}" ]]; then
  echo "Backup file or .sha256 manifest missing" >&2
  exit 1
fi

sha256sum -c "${SHA_FILE}"
gzip -t "${BACKUP_FILE}"

gunzip -c "${BACKUP_FILE}" | mysql \
  --host="${MYSQL_HOST:-mysql}" \
  --user="${MYSQL_USER:?MYSQL_USER required}" \
  --password="${MYSQL_PASSWORD:?MYSQL_PASSWORD required}" \
  "${MYSQL_DATABASE:?MYSQL_DATABASE required}"

echo "Restore completed from ${BACKUP_FILE}"
