"""API endpoint discovery, normalization, and inventory management service."""

import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.base import utc_now
from app.models.api_endpoint import ApiEndpoint
from app.models.api_request import ApiRequest

_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_SEGMENT_RE = re.compile(r"^\d+$")
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_IGNORED_METHODS = {"HEAD", "OPTIONS"}


def normalize_request_path(raw_path: str) -> str:
    """Normalize a raw HTTP path safely while preserving readable endpoint segments."""
    cleaned = (raw_path or "/").strip()
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    if len(cleaned) > 1:
        cleaned = cleaned.rstrip("/")
    return cleaned[:512]


def normalize_inventory_path(raw_path: str) -> str:
    """Collapse dynamic IDs/UUIDs in undocumented paths to prevent inventory bloat."""
    cleaned = normalize_request_path(raw_path)
    if cleaned == "/":
        return "/"
    segments: List[str] = []
    for segment in cleaned.split("/")[1:]:
        if _NUMERIC_SEGMENT_RE.match(segment):
            segments.append("{id}")
        elif _UUID_SEGMENT_RE.match(segment):
            segments.append("{uuid}")
        elif _HEX_TOKEN_RE.match(segment):
            segments.append("{token}")
        else:
            segments.append(segment[:64])
    return ("/" + "/".join(segments))[:512]


def _iter_api_routes(app: Any) -> List[Any]:
    """Yield FastAPI API route objects across flattened, _IncludedRouter, and Mount layouts."""
    discovered: List[Any] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()

    def _add_candidate(candidate: Any) -> None:
        path = getattr(candidate, "path", None)
        methods = getattr(candidate, "methods", None)
        dependant = getattr(candidate, "dependant", None)
        if not path or not methods or dependant is None:
            return
        if not getattr(candidate, "include_in_schema", True):
            return
        norm_methods = tuple(sorted(m.upper() for m in methods if m.upper() not in _IGNORED_METHODS))
        if not norm_methods:
            return
        key = (normalize_request_path(str(path)), norm_methods)
        if key not in seen:
            seen.add(key)
            discovered.append(candidate)

    def _walk(routes: Any) -> None:
        for route in routes or ():
            if isinstance(route, APIRoute):
                _add_candidate(route)
            elif hasattr(route, "effective_candidates"):
                for candidate in route.effective_candidates():
                    _add_candidate(candidate)
            elif hasattr(route, "routes"):
                _walk(route.routes)
            elif hasattr(route, "app") and hasattr(route.app, "routes"):
                _walk(route.app.routes)

    _walk(getattr(app, "routes", ()))
    return discovered


def _inspect_route_security(route: Any) -> Tuple[bool, Optional[str]]:
    """Inspect a FastAPI route dependency tree for auth and RBAC role metadata."""
    requires_auth = False
    expected_roles: List[str] = []

    stack = list(route.dependant.dependencies)
    visited = set()
    while stack:
        dep = stack.pop()
        call = dep.call
        if call is None or id(call) in visited:
            continue
        visited.add(id(call))

        call_name = getattr(call, "__name__", "")
        if call_name == "get_current_user" or getattr(call, "_requires_auth", False):
            requires_auth = True
        allowed_roles = getattr(call, "_allowed_roles", None)
        if allowed_roles:
            requires_auth = True
            for role in allowed_roles:
                if role not in expected_roles:
                    expected_roles.append(role)

        stack.extend(dep.dependencies)

    expected_role_str = ",".join(expected_roles) if expected_roles else None
    return requires_auth, expected_role_str


def sync_documented_endpoints(app: FastAPI, db: Session) -> Dict[str, int]:
    """Discover all FastAPI APIRoutes and upsert them into the api_endpoints table."""
    excluded = settings.excluded_monitoring_paths
    discovered_total = 0
    created = 0
    updated = 0
    now = utc_now()

    for route in _iter_api_routes(app):
        path = normalize_request_path(route.path)
        if path in excluded:
            continue
        methods = sorted(
            m.upper() for m in (route.methods or set()) if m.upper() not in _IGNORED_METHODS
        )
        requires_auth, expected_role = _inspect_route_security(route)

        for method in methods:
            discovered_total += 1
            existing = db.scalar(
                select(ApiEndpoint).where(
                    ApiEndpoint.path == path,
                    ApiEndpoint.method == method,
                )
            )
            if existing is None:
                db.add(
                    ApiEndpoint(
                        path=path,
                        method=method,
                        is_documented=True,
                        is_active=True,
                        requires_auth=requires_auth,
                        expected_role=expected_role,
                        request_count=0,
                        unexpected_access_count=0,
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                )
                created += 1
            else:
                changed = False
                if not existing.is_documented:
                    existing.is_documented = True
                    changed = True
                if not existing.is_active:
                    existing.is_active = True
                    changed = True
                if existing.requires_auth != requires_auth:
                    existing.requires_auth = requires_auth
                    changed = True
                if existing.expected_role != expected_role:
                    existing.expected_role = expected_role
                    changed = True
                if changed:
                    updated += 1

    db.commit()
    return {
        "discovered_total": discovered_total,
        "created": created,
        "updated": updated,
    }


def resolve_endpoint_for_request(
    db: Session,
    *,
    method: str,
    raw_path: str,
    route_template: Optional[str],
    is_documented_route: bool,
    status_code: int,
) -> Tuple[ApiEndpoint, bool, bool]:
    """Match or discover an endpoint record and update traffic/unexpected counters.

    Returns (endpoint, is_undocumented_access, is_unexpected_access).
    """
    now = utc_now()
    method_upper = method.upper()[:16]

    if is_documented_route and route_template:
        inv_path = normalize_request_path(route_template)
        is_undocumented = False
    else:
        # Preserve template path on 405 Method Not Allowed if FastAPI matched the path.
        inv_path = (
            normalize_request_path(route_template)
            if route_template
            else normalize_inventory_path(raw_path)
        )
        is_undocumented = True

    endpoint = db.scalar(
        select(ApiEndpoint).where(
            ApiEndpoint.path == inv_path,
            ApiEndpoint.method == method_upper,
        )
    )

    if endpoint is None:
        endpoint = ApiEndpoint(
            path=inv_path,
            method=method_upper,
            is_documented=not is_undocumented,
            is_active=True,
            requires_auth=False,
            expected_role=None,
            request_count=0,
            unexpected_access_count=0,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(endpoint)
        db.flush()

    endpoint.request_count += 1
    endpoint.last_seen_at = now

    is_unexpected = is_undocumented or not endpoint.is_documented or status_code in (401, 403, 405)
    if is_unexpected:
        endpoint.unexpected_access_count += 1

    return endpoint, (not endpoint.is_documented), is_unexpected


def query_inventory(
    db: Session,
    *,
    is_documented: Optional[bool] = None,
    method: Optional[str] = None,
    unexpected_only: bool = False,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    """Return filtered API inventory list alongside overall inventory summary counts."""
    filters = []
    if is_documented is not None:
        filters.append(ApiEndpoint.is_documented == is_documented)
    if method:
        filters.append(ApiEndpoint.method == method.upper())
    if unexpected_only:
        filters.append(ApiEndpoint.unexpected_access_count > 0)
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(or_(ApiEndpoint.path.ilike(pattern), ApiEndpoint.method.ilike(pattern)))

    total_stmt = select(func.count(ApiEndpoint.id))
    if filters:
        total_stmt = total_stmt.where(*filters)
    total = db.scalar(total_stmt) or 0

    items_stmt = (
        select(ApiEndpoint)
        .order_by(
            ApiEndpoint.is_documented.asc(),
            ApiEndpoint.unexpected_access_count.desc(),
            ApiEndpoint.request_count.desc(),
            ApiEndpoint.path.asc(),
        )
        .offset(offset)
        .limit(limit)
    )
    if filters:
        items_stmt = items_stmt.where(*filters)
    items = list(db.scalars(items_stmt))

    total_endpoints = db.scalar(select(func.count(ApiEndpoint.id))) or 0
    documented_count = (
        db.scalar(select(func.count(ApiEndpoint.id)).where(ApiEndpoint.is_documented.is_(True)))
        or 0
    )
    undocumented_count = total_endpoints - documented_count
    unexpected_endpoints = (
        db.scalar(
            select(func.count(ApiEndpoint.id)).where(ApiEndpoint.unexpected_access_count > 0)
        )
        or 0
    )

    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "summary": {
            "total_endpoints": total_endpoints,
            "documented_count": documented_count,
            "undocumented_count": undocumented_count,
            "endpoints_with_unexpected_access": unexpected_endpoints,
        },
    }


def get_endpoint_detail(db: Session, endpoint_id: int) -> Optional[Dict[str, Any]]:
    """Fetch a single inventory endpoint with aggregated traffic metrics."""
    endpoint = db.get(ApiEndpoint, endpoint_id)
    if endpoint is None:
        return None

    requests = list(
        db.scalars(
            select(ApiRequest)
            .where(ApiRequest.endpoint_id == endpoint_id)
            .order_by(ApiRequest.timestamp.desc())
        )
    )

    total_logged = len(requests)
    error_count = sum(1 for r in requests if r.status_code >= 400)
    unique_ips = len({r.source_ip for r in requests})
    avg_rt = (
        round(sum(r.response_time_ms for r in requests) / total_logged, 2)
        if total_logged
        else 0.0
    )
    max_rt = round(max((r.response_time_ms for r in requests), default=0.0), 2)
    status_counter = Counter(str(r.status_code) for r in requests)

    return {
        "endpoint": endpoint,
        "total_logged_requests": total_logged,
        "error_count": error_count,
        "unique_source_ips": unique_ips,
        "avg_response_time_ms": avg_rt,
        "max_response_time_ms": max_rt,
        "status_code_breakdown": dict(sorted(status_counter.items())),
        "recent_requests": requests[:10],
    }
