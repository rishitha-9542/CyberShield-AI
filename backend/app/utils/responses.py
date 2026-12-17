"""Standardized API response envelope and error helpers."""

from typing import Any, Optional
from flask import jsonify


def success_response(
    data: Any = None,
    meta: Optional[dict] = None,
    status_code: int = 200,
):
    """Return a standardized JSON success envelope."""
    payload = {
        "success": True,
        "data": data,
        "meta": meta,
        "error": None,
    }
    return jsonify(payload), status_code


def error_response(
    code: str,
    message: str,
    status_code: int = 400,
    details: Optional[dict] = None,
):
    """Return a standardized JSON error envelope."""
    payload = {
        "success": False,
        "data": None,
        "error": {
            "code": code,
            "message": message,
            "details": details or {},
        },
    }
    return jsonify(payload), status_code
