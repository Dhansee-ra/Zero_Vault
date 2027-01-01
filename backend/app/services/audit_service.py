"""Tamper-evident SHA-256 hash-chained audit logging and checkpoint verification."""

import asyncio
import json
import uuid
from datetime import UTC
from pathlib import Path
from typing import Any

from sqlalchemy import event, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import compute_audit_hash
from app.database.base import utc_now
from app.models.audit import AuditCheckpoint, AuditLog
from app.schemas.files import AuditVerifyResponse

logger = get_logger(__name__)

GENESIS_HASH = "0" * 64
AUDIT_ADVISORY_LOCK_KEY = 90017001

# Used to serialize audit chain appends when running against SQLite in local dev/tests
_sqlite_audit_lock = asyncio.Lock()


def _normalize_ts_iso(dt: Any) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.isoformat()


async def append_audit_log(
    db: AsyncSession,
    action: str,
    user_id: uuid.UUID | None = None,
    file_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
    source: str = "server",
) -> AuditLog:
    """Append an audit log entry chained to the previous record's SHA-256 hash.

    Caller owns transaction commit/rollback; on PostgreSQL this acquires a
    transaction-scoped advisory lock so concurrent requests cannot fork the chain.
    """
    safe_metadata = dict(metadata or {})
    dialect = db.bind.dialect.name if db.bind is not None else "sqlite"

    async def _insert_entry() -> AuditLog:
        if dialect == "postgresql":
            await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_ADVISORY_LOCK_KEY})

        latest_stmt = select(AuditLog).order_by(AuditLog.sequence_number.desc()).limit(1)
        if dialect == "postgresql":
            latest_stmt = latest_stmt.with_for_update()

        result = await db.execute(latest_stmt)
        latest = result.scalar_one_or_none()

        next_seq = 1 if latest is None else latest.sequence_number + 1
        prev_hash = GENESIS_HASH if latest is None else latest.current_hash
        now = utc_now()
        ts_iso = _normalize_ts_iso(now)

        current_hash = compute_audit_hash(
            sequence_number=next_seq,
            user_id=str(user_id) if user_id else None,
            file_id=str(file_id) if file_id else None,
            action=action,
            source=source,
            timestamp_iso=ts_iso,
            previous_hash=prev_hash,
            metadata=safe_metadata,
        )

        entry = AuditLog(
            sequence_number=next_seq,
            user_id=user_id,
            file_id=file_id,
            action=action,
            source=source,
            timestamp=now,
            previous_hash=prev_hash,
            current_hash=current_hash,
            event_metadata=safe_metadata,
        )
        db.add(entry)
        await db.flush()
        return entry

    if dialect == "sqlite":
        if not db.info.get("_holding_sqlite_audit_lock"):
            await _sqlite_audit_lock.acquire()
            db.info["_holding_sqlite_audit_lock"] = True

            if not db.info.get("_audit_listener_attached"):
                db.info["_audit_listener_attached"] = True

                def _release_on_tx_end(session: Any, _transaction: Any) -> None:
                    if not session.in_transaction():
                        if session.info.pop("_holding_sqlite_audit_lock", False):
                            if _sqlite_audit_lock.locked():
                                _sqlite_audit_lock.release()

                event.listen(db.sync_session, "after_transaction_end", _release_on_tx_end)
        try:
            return await _insert_entry()
        except Exception:
            if db.info.pop("_holding_sqlite_audit_lock", False) and _sqlite_audit_lock.locked():
                _sqlite_audit_lock.release()
            raise
    return await _insert_entry()


async def create_audit_checkpoint(
    db: AsyncSession,
    external_destination: str | None = None,
) -> AuditCheckpoint | None:
    """Snapshot current audit chain head to DB checkpoint table and external append file."""
    settings = get_settings()
    destination = external_destination or settings.audit_checkpoint_file

    latest_result = await db.execute(
        select(AuditLog).order_by(AuditLog.sequence_number.desc()).limit(1)
    )
    latest = latest_result.scalar_one_or_none()
    if latest is None:
        return None

    count_result = await db.execute(select(func.count(AuditLog.id)))
    total_count = int(count_result.scalar_one() or 0)

    checkpoint = AuditCheckpoint(
        sequence_number=latest.sequence_number,
        chain_hash=latest.current_hash,
        record_count=total_count,
        external_destination=destination,
    )
    db.add(checkpoint)
    await db.flush()

    try:
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "checkpoint_id": str(checkpoint.id),
            "sequence_number": checkpoint.sequence_number,
            "chain_hash": checkpoint.chain_hash,
            "record_count": checkpoint.record_count,
            "created_at": _normalize_ts_iso(checkpoint.created_at),
        }
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
    except OSError as exc:
        logger.warning("audit_checkpoint_file_write_failed", error=str(exc))

    return checkpoint


def _read_latest_external_checkpoint(destination: str) -> dict[str, Any] | None:
    path = Path(destination)
    if not path.exists():
        return None
    try:
        lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not lines:
            return None
        return json.loads(lines[-1])
    except Exception:
        return None


async def verify_audit_chain(db: AsyncSession) -> AuditVerifyResponse:
    """Walk the entire audit log sequence and verify SHA-256 hash chain + checkpoints."""
    settings = get_settings()
    result = await db.execute(select(AuditLog).order_by(AuditLog.sequence_number.asc()))
    rows = list(result.scalars().all())

    if not rows:
        return AuditVerifyResponse(
            valid=True,
            total_records=0,
            verified_records=0,
            head_sequence=None,
            head_hash=None,
            checkpoint_matched=None,
            latest_checkpoint_sequence=None,
        )

    expected_prev_hash = GENESIS_HASH
    expected_seq = 1
    verified_count = 0

    for row in rows:
        if row.sequence_number != expected_seq:
            return AuditVerifyResponse(
                valid=False,
                total_records=len(rows),
                verified_records=verified_count,
                first_broken_sequence=expected_seq,
                reason=f"Sequence gap or out-of-order record: expected {expected_seq}, found {row.sequence_number}",
                head_sequence=rows[-1].sequence_number,
                head_hash=rows[-1].current_hash,
            )

        if row.previous_hash != expected_prev_hash:
            return AuditVerifyResponse(
                valid=False,
                total_records=len(rows),
                verified_records=verified_count,
                first_broken_sequence=row.sequence_number,
                reason="Previous hash link mismatch (possible tampering or deletion)",
                head_sequence=rows[-1].sequence_number,
                head_hash=rows[-1].current_hash,
            )

        recomputed = compute_audit_hash(
            sequence_number=row.sequence_number,
            user_id=str(row.user_id) if row.user_id else None,
            file_id=str(row.file_id) if row.file_id else None,
            action=row.action,
            source=row.source,
            timestamp_iso=_normalize_ts_iso(row.timestamp),
            previous_hash=row.previous_hash,
            metadata=row.event_metadata or {},
        )

        if recomputed != row.current_hash:
            return AuditVerifyResponse(
                valid=False,
                total_records=len(rows),
                verified_records=verified_count,
                first_broken_sequence=row.sequence_number,
                reason="Current record SHA-256 digest mismatch (record content modified)",
                head_sequence=rows[-1].sequence_number,
                head_hash=rows[-1].current_hash,
            )

        expected_prev_hash = row.current_hash
        expected_seq += 1
        verified_count += 1

    # Cross-check against latest DB checkpoint and external checkpoint file if available
    cp_result = await db.execute(
        select(AuditCheckpoint).order_by(AuditCheckpoint.sequence_number.desc()).limit(1)
    )
    latest_cp = cp_result.scalar_one_or_none()
    checkpoint_matched: bool | None = None
    latest_cp_seq: int | None = None

    row_by_seq = {r.sequence_number: r for r in rows}

    if latest_cp is not None:
        latest_cp_seq = latest_cp.sequence_number
        anchored_row = row_by_seq.get(latest_cp.sequence_number)
        if anchored_row is None or anchored_row.current_hash != latest_cp.chain_hash:
            return AuditVerifyResponse(
                valid=False,
                total_records=len(rows),
                verified_records=verified_count,
                first_broken_sequence=latest_cp.sequence_number,
                reason="Audit chain disagrees with internal checkpoint anchor (truncation or rewrite detected)",
                head_sequence=rows[-1].sequence_number,
                head_hash=rows[-1].current_hash,
                checkpoint_matched=False,
                latest_checkpoint_sequence=latest_cp_seq,
            )
        checkpoint_matched = True

    ext_cp = _read_latest_external_checkpoint(settings.audit_checkpoint_file)
    if ext_cp is not None:
        ext_seq = int(ext_cp["sequence_number"])
        ext_hash = str(ext_cp["chain_hash"])
        latest_cp_seq = ext_seq
        anchored_row = row_by_seq.get(ext_seq)
        if anchored_row is None or anchored_row.current_hash != ext_hash:
            return AuditVerifyResponse(
                valid=False,
                total_records=len(rows),
                verified_records=verified_count,
                first_broken_sequence=ext_seq,
                reason="Audit chain disagrees with external checkpoint file (full rewrite or truncation detected)",
                head_sequence=rows[-1].sequence_number,
                head_hash=rows[-1].current_hash,
                checkpoint_matched=False,
                latest_checkpoint_sequence=ext_seq,
            )
        checkpoint_matched = True

    return AuditVerifyResponse(
        valid=True,
        total_records=len(rows),
        verified_records=verified_count,
        head_sequence=rows[-1].sequence_number,
        head_hash=rows[-1].current_hash,
        checkpoint_matched=checkpoint_matched,
        latest_checkpoint_sequence=latest_cp_seq,
    )
