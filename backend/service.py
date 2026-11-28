"""Transactional event persistence and acknowledged simulated response state."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from uuid import uuid4

from sqlalchemy import case, func
from sqlalchemy.exc import IntegrityError

from backend.models import Alert, BlockedIP, FirewallEvent, ResponseCommand
from backend.schemas import AlertIngest, FirewallActionIn, ReconcileIn, RULE_REASON_THREAT


class ConflictError(ValueError):
    pass


class MissingRecordError(ValueError):
    pass


UNRESOLVED_BLOCK_STATUSES = ("ACTIVE", "EXPIRY_PENDING", "UNBLOCK_REQUESTED")


def _is_rule_promoted_expr():
    return (Alert.decision_action == "candidate") & func.coalesce(
        Alert.decision_reason.in_(tuple(RULE_REASON_THREAT)), False)


def _effective_label_expr():
    # ponytail: derive rule threat in SQL instead of migrating Alert; add a column only if dynamic rules arrive.
    return case(
        *[(
            (Alert.decision_action == "candidate") & (Alert.decision_reason == reason),
            threat,
        ) for reason, threat in RULE_REASON_THREAT.items()],
        else_=Alert.label,
    )


def fingerprint(payload, sensor_id):
    serialized = json.dumps({"sensor_id": sensor_id, "payload": payload}, sort_keys=True,
                            separators=(",", ":"), allow_nan=False)
    return sha256(serialized.encode()).hexdigest()


@dataclass
class DetectionResult:
    alert: Alert
    created: bool


class AlertService:
    @staticmethod
    def _prepare_detection(payload, sensor_id):
        envelope = payload if isinstance(payload, AlertIngest) else AlertIngest.model_validate(payload)
        body = envelope.model_dump(mode="json")
        # Preserve schema-v1 fingerprints for deliveries made before optional capture timing.
        for name in ("capture_time", "capture_start", "capture_available_at"):
            if body["event"][name] is None:
                del body["event"][name]
        return envelope, body, fingerprint(body, sensor_id)

    @staticmethod
    def _build_detection_rows(envelope, body, digest, sensor_id, known_blocks):
        event = envelope.event
        alert = Alert(event_id=str(event.event_id), observed_at=event.observed_at,
            source=event.source, src_ip=str(event.src_ip), dst_ip=str(event.dst_ip),
            src_port=event.src_port, dst_port=event.dst_port, protocol=event.protocol,
            label=event.label, confidence=event.confidence, probabilities=event.probabilities,
            features=event.features, model_scope=event.model_scope, model_run=event.model_run,
            model_sha256=event.model_sha256, sensor_id=sensor_id, payload_sha256=digest,
            payload=body, decision_action=envelope.decision.action, decision_reason=envelope.decision.reason)
        proposal = envelope.firewall
        if proposal and proposal.status in ("already_simulated", "already_blocked"):
            block = proposal.block
            recorded = known_blocks(str(block.block_id))
            if recorded and (
                recorded.sensor_id, recorded.ip, recorded.mode, recorded.threat,
                recorded.blocked_at, recorded.unblock_at,
            ) != (
                sensor_id, str(block.ip), block.mode, block.threat, block.blocked_at, block.unblock_at,
            ):
                raise ConflictError("Existing block metadata conflicts with the recorded block")
        new_block = None
        if proposal and proposal.status in ("would_block", "blocked"):
            block = proposal.block
            new_block = BlockedIP(block_id=str(block.block_id), sensor_id=sensor_id,
                ip=str(proposal.ip), threat=proposal.threat, mode=proposal.mode, command=proposal.command,
                status="ACTIVE", blocked_at=block.blocked_at, unblock_at=block.unblock_at)
        return alert, new_block

    @staticmethod
    def record_detection(db, payload, sensor_id):
        envelope, body, digest = AlertService._prepare_detection(payload, sensor_id)
        event = envelope.event
        existing = db.query(Alert).filter_by(event_id=str(event.event_id)).first()
        if existing:
            if existing.payload_sha256 != digest or existing.sensor_id != sensor_id:
                raise ConflictError("Event ID already exists with a different payload or owner")
            return DetectionResult(existing, False)
        alert, new_block = AlertService._build_detection_rows(
            envelope, body, digest, sensor_id,
            lambda block_id: db.query(BlockedIP).filter_by(block_id=block_id).first(),
        )
        db.add(alert)
        if new_block is not None:
            db.add(new_block)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            existing = db.query(Alert).filter_by(event_id=str(event.event_id)).first()
            if existing and existing.payload_sha256 == digest and existing.sensor_id == sensor_id:
                return DetectionResult(existing, False)
            raise ConflictError("Event or block identity conflicts with an existing record") from exc
        return DetectionResult(alert, True)

    @staticmethod
    def record_detection_batch(db, payloads, sensor_id):
        if not payloads:
            return []
        prepared = [AlertService._prepare_detection(item, sensor_id) for item in payloads]
        event_ids = list({str(env.event.event_id) for env, _, _ in prepared})
        existing_alerts = {
            row.event_id: row for row in db.query(Alert).filter(Alert.event_id.in_(event_ids)).all()
        }
        check_block_ids = list({
            str(env.firewall.block.block_id) for env, _, _ in prepared
            if env.firewall and env.firewall.block
            and env.firewall.status in ("already_simulated", "already_blocked")
        })
        existing_blocks = ({
            row.block_id: row for row in db.query(BlockedIP).filter(BlockedIP.block_id.in_(check_block_ids)).all()
        } if check_block_ids else {})
        pending_alerts, results = {}, []
        for envelope, body, digest in prepared:
            eid = str(envelope.event.event_id)
            if eid in existing_alerts:
                existing = existing_alerts[eid]
                if existing.payload_sha256 != digest or existing.sensor_id != sensor_id:
                    raise ConflictError("Event ID already exists with a different payload or owner")
                results.append(DetectionResult(existing, False))
                continue
            if eid in pending_alerts:
                prev_alert, prev_digest = pending_alerts[eid]
                if prev_digest != digest:
                    raise ConflictError("Event ID already exists with a different payload or owner")
                results.append(DetectionResult(prev_alert, False))
                continue
            alert, new_block = AlertService._build_detection_rows(
                envelope, body, digest, sensor_id,
                lambda bid: existing_blocks.get(bid),
            )
            db.add(alert)
            pending_alerts[eid] = (alert, digest)
            if new_block is not None:
                db.add(new_block)
                existing_blocks[new_block.block_id] = new_block
            results.append(DetectionResult(alert, True))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            return [AlertService.record_detection(db, item, sensor_id) for item in payloads]
        return results

    @staticmethod
    def expire_due(db):
        count = db.query(BlockedIP).filter(BlockedIP.status == "ACTIVE",
            BlockedIP.unblock_at <= datetime.now(timezone.utc)).update(
                {BlockedIP.status: "EXPIRY_PENDING"}, synchronize_session=False)
        if count:
            db.commit()
            db.expire_all()

    @staticmethod
    def list_alerts(db, skip=0, limit=50, label=None, min_confidence=None, detection_source=None):
        query = db.query(Alert)
        if label:
            target = label.upper()
            query = query.filter((Alert.label == target) | (_effective_label_expr() == target))
        if min_confidence is not None:
            query = query.filter(Alert.confidence >= min_confidence)
        if detection_source == "rule":
            query = query.filter(_is_rule_promoted_expr())
        elif detection_source == "model":
            query = query.filter(~_is_rule_promoted_expr())
        return query.order_by(Alert.observed_at.desc(), Alert.id.desc()).offset(skip).limit(limit).all()

    @staticmethod
    def get_summary_stats(db):
        AlertService.expire_due(db)
        effective = _effective_label_expr()
        counts = dict(db.query(effective, func.count(Alert.id)).group_by(effective).all())
        rule_promoted = db.query(func.count(Alert.id)).filter(_is_rule_promoted_expr()).scalar() or 0
        mode_counts = dict(
            db.query(BlockedIP.mode, func.count(BlockedIP.id))
            .filter(BlockedIP.status.in_(UNRESOLVED_BLOCK_STATUSES))
            .group_by(BlockedIP.mode)
            .all()
        )
        simulated = mode_counts.get("dry_run", 0)
        enforced = mode_counts.get("enforced", 0)
        response_mode = "enforced" if enforced and not simulated else ("mixed" if enforced and simulated else "dry_run")
        return {"total_events": sum(counts.values()), "total_attacks": sum(
            count for label, count in counts.items() if label != "BENIGN"),
            "rule_promoted_attacks": int(rule_promoted),
            "active_blocked_ips": enforced, "active_simulated_blocks": simulated,
            "pending_unblocks": db.query(func.count(ResponseCommand.command_id)).filter_by(status="PENDING").scalar() or 0,
            "threat_distribution": counts, "response_mode": response_mode}

    @staticmethod
    def get_analytics(db, minutes=60):
        """Bounded-size SQL aggregates over persisted flows, never invented packets."""
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=minutes)
        seconds = minutes * 60 // 20
        # Compare native UTC timestamps so subsecond boundaries agree on both DBs.
        index = case(*[(Alert.observed_at < start + timedelta(seconds=(i + 1) * seconds), i)
                       for i in range(19)], else_=19)
        window = (Alert.observed_at >= start, Alert.observed_at < end)
        is_attack = (Alert.label != "BENIGN") | _is_rule_promoted_expr()
        grouped = db.query(index, func.count(Alert.id),
            func.sum(case((is_attack, 1), else_=0))).filter(*window).group_by(index).all()
        counts = {int(slot): (int(total), int(attacks)) for slot, total, attacks in grouped}
        buckets = [{"start": start + timedelta(seconds=i * seconds),
                    "end": start + timedelta(seconds=(i + 1) * seconds),
                    "total": counts.get(i, (0, 0))[0], "attacks": counts.get(i, (0, 0))[1]}
                   for i in range(20)]
        protocols = db.query(Alert.protocol, func.count(Alert.id)).filter(*window).group_by(Alert.protocol).all()
        sources = db.query(Alert.src_ip, func.count(Alert.id).label("count")).filter(
            *window, is_attack).group_by(Alert.src_ip).order_by(
                func.count(Alert.id).desc(), Alert.src_ip).limit(5).all()
        return {"window_minutes": minutes, "window_start": start, "window_end": end,
                "time_basis": "observed_at", "buckets": buckets,
                "total_flows": sum(row["total"] for row in buckets),
                "attack_flows": sum(row["attacks"] for row in buckets),
                "protocols": [{"protocol": int(protocol), "count": int(count)} for protocol, count in protocols],
                "top_sources": [{"ip": ip, "count": int(count)} for ip, count in sources]}

    @staticmethod
    def list_blocked_ips(db, status="ACTIVE", skip=0, limit=50):
        AlertService.expire_due(db)
        query = db.query(BlockedIP)
        if status:
            query = query.filter(BlockedIP.status == status)
        return query.order_by(BlockedIP.blocked_at.desc(), BlockedIP.id.desc()).offset(skip).limit(limit).all()

    @staticmethod
    def request_unblock(db, ip, requested_by, block_id=None):
        AlertService.expire_due(db)
        query = db.query(BlockedIP).filter(BlockedIP.ip == str(ip), BlockedIP.status.in_(UNRESOLVED_BLOCK_STATUSES))
        if block_id is not None:
            query = query.filter(BlockedIP.block_id == str(block_id))
        record = query.order_by(BlockedIP.id.desc()).first()
        if record is None:
            raise MissingRecordError("No pending or active simulated block for this IP")
        if not record.block_id or not record.sensor_id:
            raise ConflictError("Legacy block has no sensor ownership; reconcile it before requesting changes")
        existing = db.query(ResponseCommand).filter_by(block_id=record.block_id).first()
        if existing:
            return existing
        command = ResponseCommand(command_id=str(uuid4()), block_id=record.block_id,
                                  sensor_id=record.sensor_id, ip=record.ip, status="PENDING", requested_by=requested_by)
        record.status = "UNBLOCK_REQUESTED"
        db.add(command)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            command = db.query(ResponseCommand).filter_by(block_id=record.block_id).first()
            if command is None:
                raise
        return command

    @staticmethod
    def pending_commands(db, sensor_id, limit=100, *, mode=None):
        block_mode = func.coalesce(BlockedIP.mode, "dry_run")
        query = db.query(ResponseCommand, block_mode).outerjoin(
            BlockedIP, BlockedIP.block_id == ResponseCommand.block_id).filter(
            ResponseCommand.sensor_id == sensor_id, ResponseCommand.status == "PENDING")
        if mode is not None:
            query = query.filter(block_mode == mode)
        return query.order_by(
            ResponseCommand.created_at, ResponseCommand.command_id).limit(limit).all()

    @staticmethod
    def record_firewall_event(db, action, sensor_id, *, commit=True):
        action = action if isinstance(action, FirewallActionIn) else FirewallActionIn.model_validate(action)
        body = action.model_dump(mode="json")
        digest = fingerprint(body, sensor_id)
        existing = db.get(FirewallEvent, str(action.action_id))
        if existing:
            if existing.payload_sha256 != digest or existing.sensor_id != sensor_id:
                raise ConflictError("Action ID has a different payload or owner")
            return existing
        block = db.query(BlockedIP).filter_by(block_id=str(action.block_id), sensor_id=sensor_id,
                                             ip=str(action.ip)).first()
        if block is None:
            raise MissingRecordError("Unknown block or sensor ownership")
        record = FirewallEvent(action_id=str(action.action_id), sensor_id=sensor_id,
                               block_id=block.block_id, payload_sha256=digest, payload=body)
        db.add(record)
        if block.status not in ("EXPIRED", "UNBLOCKED", "ROLLED_BACK"):
            if action.reason == "rollback":
                block.status = "ROLLED_BACK"
            elif action.reason == "expired":
                block.status = "EXPIRED"
            else:
                block.status = "UNBLOCKED"
            block.unblocked_at = datetime.now(timezone.utc)
        if commit:
            try:
                db.commit()
            except IntegrityError as exc:
                db.rollback()
                existing = db.get(FirewallEvent, str(action.action_id))
                if existing and existing.payload_sha256 == digest and existing.sensor_id == sensor_id:
                    return existing
                raise ConflictError("Conflicting action identity") from exc
        return record

    @staticmethod
    def reconcile_sensor_blocks(db, payload, sensor_id):
        envelope = payload if isinstance(payload, ReconcileIn) else ReconcileIn.model_validate(payload)
        keep_ids = {str(item) for item in envelope.active_block_ids}
        now = datetime.now(timezone.utc)
        rows = db.query(BlockedIP).filter(
            BlockedIP.sensor_id == sensor_id,
            BlockedIP.mode == "enforced",
            BlockedIP.status.in_(UNRESOLVED_BLOCK_STATUSES),
        ).all()
        rolled_back_ids = []
        for row in rows:
            if row.block_id not in keep_ids:
                row.status = "ROLLED_BACK"
                row.unblocked_at = now
                if row.block_id:
                    rolled_back_ids.append(row.block_id)
        if rolled_back_ids:
            db.query(ResponseCommand).filter(
                ResponseCommand.sensor_id == sensor_id,
                ResponseCommand.block_id.in_(rolled_back_ids),
                ResponseCommand.status == "PENDING",
            ).update(
                {
                    ResponseCommand.status: "CANCELLED",
                    ResponseCommand.acknowledged_at: now,
                    ResponseCommand.result: {"reason": envelope.reason},
                },
                synchronize_session=False,
            )
        if rows:
            db.commit()
        return {"status": "reconciled", "rolled_back": len(rolled_back_ids), "reason": envelope.reason}

    @staticmethod
    def acknowledge_command(db, command_id, action, sensor_id):
        command = db.query(ResponseCommand).filter_by(command_id=str(command_id), sensor_id=sensor_id).first()
        if command is None:
            raise MissingRecordError("Unknown command or sensor ownership")
        body = action.model_dump(mode="json")
        if str(action.block_id) != command.block_id or str(action.ip) != command.ip or action.reason != "manual":
            raise ConflictError("Acknowledgement does not match the requested block")
        if command.status == "ACKNOWLEDGED":
            if command.result != body:
                raise ConflictError("Command already has a different acknowledgement")
            return command
        AlertService.record_firewall_event(db, action, sensor_id, commit=False)
        command.status, command.result = "ACKNOWLEDGED", body
        command.acknowledged_at = datetime.now(timezone.utc)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            command = db.get(ResponseCommand, str(command_id))
            if command and command.sensor_id == sensor_id and command.result == body:
                return command
            raise ConflictError("Conflicting command acknowledgement") from exc
        return command
