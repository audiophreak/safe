"""Versioned, transactional schema migrations.

* Each migration runs in its own ``BEGIN IMMEDIATE`` transaction together with its
  ``schema_migrations`` row: it is applied completely or not at all.
* Before migrating a database that already holds data, an online backup is written to
  ``backups/state-v<from>-<timestamp>.db`` (0600).
* Re-running is a no-op (repeatable). A recorded migration whose checksum differs from the code,
  or a database newer than the code, is refused (no silent downgrade or drift).
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from safe_framework.errors import StateCorruption
from safe_framework.fsutil import create_private_file, ensure_private_dir
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]

    @property
    def checksum(self) -> str:
        h = hashlib.sha256()
        h.update(f"{self.version}:{self.name}\n".encode())
        for s in self.statements:
            h.update(s.strip().encode() + b"\n;\n")
        return h.hexdigest()


ASSESSMENT_STATES = (
    "'CREATED','QUEUED','PREPARING','RUNNING','WAITING_FOR_APPROVAL','WAITING_FOR_DEPENDENCY',"
    "'COMPLETED','COMPLETED_WITH_LIMITATIONS','FAILED','STOP_REQUESTED','STOPPING','STOPPED','INTERRUPTED'"
)

V1 = Migration(
    version=1,
    name="initial M1 schema",
    statements=(
        """CREATE TABLE targets (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            path TEXT NOT NULL,
            st_dev INTEGER NOT NULL,
            st_ino INTEGER NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('active','removed')),
            ai_allowed INTEGER NOT NULL DEFAULT 0 CHECK (ai_allowed IN (0,1)),
            attestation TEXT NOT NULL,
            registered_at TEXT NOT NULL,
            removed_at TEXT
        )""",
        "CREATE UNIQUE INDEX targets_active_name ON targets(name) WHERE status = 'active'",
        "CREATE UNIQUE INDEX targets_active_path ON targets(path) WHERE status = 'active'",
        f"""CREATE TABLE assessments (
            id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL REFERENCES targets(id),
            depth TEXT NOT NULL CHECK (depth IN ('quick','standard','deep')),
            mode TEXT NOT NULL CHECK (mode IN ('simulated')),
            state TEXT NOT NULL CHECK (state IN ({ASSESSMENT_STATES})),
            state_reason TEXT,
            idempotency_key TEXT NOT NULL UNIQUE,
            request_sha256 TEXT NOT NULL,
            config_sha256 TEXT NOT NULL,
            run_epoch INTEGER NOT NULL DEFAULT 0,
            stop_mode TEXT CHECK (stop_mode IS NULL OR stop_mode IN ('graceful','force')),
            stop_requested_at TEXT,
            grace_seconds REAL,
            snapshot_commit TEXT NOT NULL,
            snapshot_sha256 TEXT,
            manifest_sha256 TEXT,
            cleanup_status TEXT NOT NULL DEFAULT 'not_applicable'
                CHECK (cleanup_status IN ('not_applicable','pending','verified','unverified')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            last_progress_at TEXT
        )""",
        "CREATE INDEX assessments_state ON assessments(state)",
        """CREATE TABLE assessment_configs (
            assessment_id TEXT PRIMARY KEY REFERENCES assessments(id),
            config_json TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
        f"""CREATE TABLE state_transitions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            from_state TEXT CHECK (from_state IS NULL OR from_state IN ({ASSESSMENT_STATES})),
            to_state TEXT NOT NULL CHECK (to_state IN ({ASSESSMENT_STATES})),
            reason TEXT,
            actor TEXT NOT NULL,
            run_epoch INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX state_transitions_assessment ON state_transitions(assessment_id, id)",
        """CREATE TABLE phase_executions (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            phase_key TEXT NOT NULL,
            ordinal INTEGER NOT NULL,
            attempt INTEGER NOT NULL,
            previous_execution_id TEXT REFERENCES phase_executions(id),
            state TEXT NOT NULL,
            required INTEGER NOT NULL CHECK (required IN (0,1)),
            availability TEXT NOT NULL
                CHECK (availability IN ('implemented','simulated','not_available','not_authorized')),
            run_epoch INTEGER NOT NULL,
            reason TEXT,
            started_at TEXT,
            finished_at TEXT,
            UNIQUE (assessment_id, phase_key, attempt)
        )""",
        """CREATE TABLE work_units (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            phase_key TEXT NOT NULL,
            unit_key TEXT NOT NULL,
            ordinal INTEGER NOT NULL,
            adapter TEXT NOT NULL,
            state TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            simulated INTEGER NOT NULL CHECK (simulated IN (0,1)),
            result_sha256 TEXT,
            result_json TEXT,
            error TEXT,
            last_phase_execution_id TEXT REFERENCES phase_executions(id),
            run_epoch INTEGER,
            started_at TEXT,
            finished_at TEXT,
            UNIQUE (assessment_id, phase_key, unit_key)
        )""",
        "CREATE INDEX work_units_assessment ON work_units(assessment_id, phase_key, ordinal)",
        """CREATE TABLE runners (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            run_epoch INTEGER NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('starting','active','exited','lost','killed')),
            pid INTEGER,
            pgid INTEGER,
            sid INTEGER,
            start_time TEXT,
            exe TEXT,
            boot_id TEXT,
            uid INTEGER,
            started_at TEXT NOT NULL,
            heartbeat_at TEXT,
            ended_at TEXT,
            exit_reason TEXT,
            UNIQUE (assessment_id, run_epoch)
        )""",
        """CREATE TABLE workers (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            runner_id TEXT NOT NULL REFERENCES runners(id),
            work_unit_id TEXT NOT NULL REFERENCES work_units(id),
            adapter TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN
                ('STARTING','ACTIVE','EXITED_OK','EXITED_ERROR','TIMED_OUT','TERMINATED','KILLED','LOST')),
            started_at TEXT NOT NULL,
            heartbeat_at TEXT,
            last_progress_at TEXT,
            ended_at TEXT,
            exit_code INTEGER,
            output_bytes INTEGER NOT NULL DEFAULT 0,
            output_truncated INTEGER NOT NULL DEFAULT 0,
            termination TEXT
        )""",
        "CREATE INDEX workers_assessment ON workers(assessment_id, state)",
        """CREATE TABLE owned_processes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            runner_id TEXT REFERENCES runners(id),
            worker_id TEXT REFERENCES workers(id),
            kind TEXT NOT NULL CHECK (kind IN ('runner','worker','descendant')),
            pid INTEGER NOT NULL,
            pgid INTEGER NOT NULL,
            sid INTEGER,
            start_time TEXT NOT NULL,
            exe TEXT,
            boot_id TEXT NOT NULL,
            uid INTEGER NOT NULL,
            argv_sha256 TEXT,
            state TEXT NOT NULL CHECK (state IN ('live','exited','terminated','killed','lost','unverified')),
            created_at TEXT NOT NULL,
            ended_at TEXT,
            note TEXT
        )""",
        "CREATE INDEX owned_processes_assessment ON owned_processes(assessment_id, state)",
        """CREATE TABLE events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            assessment_id TEXT REFERENCES assessments(id),
            phase_execution_id TEXT,
            worker_id TEXT,
            type TEXT NOT NULL,
            level TEXT NOT NULL CHECK (level IN ('debug','info','warning','error')),
            created_at TEXT NOT NULL,
            mono_ns INTEGER NOT NULL,
            payload_json TEXT NOT NULL
        )""",
        "CREATE INDEX events_assessment_seq ON events(assessment_id, seq)",
        """CREATE TABLE checkpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            run_epoch INTEGER NOT NULL,
            reason TEXT NOT NULL,
            completed_units_json TEXT NOT NULL,
            incomplete_units_json TEXT NOT NULL,
            snapshot_sha256 TEXT,
            manifest_sha256 TEXT,
            config_sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX checkpoints_assessment ON checkpoints(assessment_id, id)",
        """CREATE TABLE authorization_manifests (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            sha256 TEXT NOT NULL,
            content_json TEXT NOT NULL,
            valid_until TEXT,
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE evidence (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            work_unit_id TEXT REFERENCES work_units(id),
            kind TEXT NOT NULL,
            relpath TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public','internal','confidential','secret')),
            simulated INTEGER NOT NULL CHECK (simulated IN (0,1)),
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX evidence_assessment ON evidence(assessment_id)",
        """CREATE TABLE assessment_outcomes (
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            run_epoch INTEGER NOT NULL,
            final_state TEXT NOT NULL,
            security_verdict TEXT NOT NULL CHECK (security_verdict IN ('NOT_ASSESSED')),
            results_sha256 TEXT,
            limitations_json TEXT NOT NULL,
            statistics_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (assessment_id, run_epoch)
        )""",
        """CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            token_sha256 TEXT NOT NULL UNIQUE,
            csrf_token TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1))
        )""",
        """CREATE TABLE launch_tokens (
            id TEXT PRIMARY KEY,
            token_sha256 TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT
        )""",
    ),
)

V2 = Migration(
    version=2,
    name="M2 standards catalogs, assessment pins and requirement exclusions",
    statements=(
        """CREATE TABLE standards_catalogs (
            catalog_id TEXT NOT NULL,
            version TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('final','draft')),
            kind TEXT NOT NULL,
            title TEXT NOT NULL,
            synthetic INTEGER NOT NULL CHECK (synthetic IN (0,1)),
            original_sha256 TEXT NOT NULL,
            normalized_sha256 TEXT NOT NULL,
            descriptor_sha256 TEXT NOT NULL,
            licence TEXT NOT NULL,
            attribution TEXT NOT NULL,
            parser TEXT NOT NULL,
            parser_version TEXT NOT NULL,
            item_count INTEGER NOT NULL,
            source_url TEXT NOT NULL,
            imported_at TEXT NOT NULL,
            PRIMARY KEY (catalog_id, version)
        )""",
        # Imported catalog versions are immutable (standards-strategy §3): updates create versions.
        """CREATE TRIGGER standards_catalogs_no_update BEFORE UPDATE ON standards_catalogs
           BEGIN SELECT RAISE(ABORT, 'imported catalog versions are immutable'); END""",
        """CREATE TABLE standards_import_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            catalog_id TEXT NOT NULL,
            version TEXT NOT NULL,
            result TEXT NOT NULL CHECK (result IN ('imported','unchanged','hash_mismatch','unpinned',
                                                   'parse_failed','count_mismatch','conflict')),
            expected_sha256 TEXT,
            actual_sha256 TEXT,
            detail TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE assessment_catalog_pins (
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            catalog_id TEXT NOT NULL,
            version TEXT NOT NULL,
            normalized_sha256 TEXT NOT NULL,
            pinned_at TEXT NOT NULL,
            PRIMARY KEY (assessment_id, catalog_id),
            FOREIGN KEY (catalog_id, version) REFERENCES standards_catalogs(catalog_id, version)
        )""",
        """CREATE TRIGGER standards_catalogs_no_delete_pinned BEFORE DELETE ON standards_catalogs
           WHEN EXISTS (SELECT 1 FROM assessment_catalog_pins p
                        WHERE p.catalog_id = OLD.catalog_id AND p.version = OLD.version)
           BEGIN SELECT RAISE(ABORT, 'catalog version is pinned by an assessment'); END""",
        """CREATE TRIGGER assessment_catalog_pins_no_update BEFORE UPDATE ON assessment_catalog_pins
           BEGIN SELECT RAISE(ABORT, 'catalog pins are immutable'); END""",
        """CREATE TABLE requirement_exclusions (
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            catalog_id TEXT NOT NULL,
            requirement_id TEXT NOT NULL,
            justification TEXT NOT NULL CHECK (length(justification) >= 10),
            decided_by TEXT NOT NULL CHECK (decided_by IN ('owner','profile')),
            created_at TEXT NOT NULL,
            PRIMARY KEY (assessment_id, catalog_id, requirement_id)
        )""",
    ),
)

V3 = Migration(
    version=3,
    name="M2 applicability profile bindings and requirement applicability uncertainty",
    statements=(
        # The full profile is stored, so historical coverage never depends on today's packaged profile.
        """CREATE TABLE assessment_profile_bindings (
            assessment_id TEXT PRIMARY KEY REFERENCES assessments(id),
            profile_id TEXT NOT NULL,
            profile_version TEXT NOT NULL,
            profile_sha256 TEXT NOT NULL,
            profile_json TEXT NOT NULL,
            bound_at TEXT NOT NULL
        )""",
        """CREATE TRIGGER assessment_profile_bindings_no_update BEFORE UPDATE ON assessment_profile_bindings
           BEGIN SELECT RAISE(ABORT, 'applicability profile bindings are immutable'); END""",
        """CREATE TRIGGER assessment_profile_bindings_no_delete BEFORE DELETE ON assessment_profile_bindings
           BEGIN SELECT RAISE(ABORT, 'applicability profile bindings are immutable'); END""",
        """CREATE TABLE requirement_uncertainties (
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            catalog_id TEXT NOT NULL,
            requirement_id TEXT NOT NULL,
            reason TEXT NOT NULL CHECK (length(reason) >= 10),
            decided_by TEXT NOT NULL CHECK (decided_by IN ('owner')),
            created_at TEXT NOT NULL,
            PRIMARY KEY (assessment_id, catalog_id, requirement_id)
        )""",
    ),
)

#: A statement handled by ``migrate`` itself: increments ``PRAGMA schema_version`` after a
#: documented ``writable_schema`` edit of a CHECK constraint (SQLite "other kinds of table schema
#: changes"). Part of the checksum like any other statement.
BUMP_SCHEMA_VERSION = "-- SAFE:bump_schema_version"

V4 = Migration(
    version=4,
    name="M3 static assessments, target kinds, scanner runs, findings and control results",
    statements=(
        # Static (real scanner) assessments; the security verdict stays NOT_ASSESSED until M7 gates.
        "PRAGMA writable_schema=ON",
        """UPDATE sqlite_schema SET sql = replace(sql, "CHECK (mode IN ('simulated'))",
           "CHECK (mode IN ('simulated','static'))") WHERE type = 'table' AND name = 'assessments'""",
        BUMP_SCHEMA_VERSION,
        "PRAGMA writable_schema=OFF",
        """ALTER TABLE targets ADD COLUMN kind TEXT NOT NULL DEFAULT 'source_repository'
           CHECK (kind IN ('source_repository','git_revision','artifact','container_image'))""",
        "ALTER TABLE targets ADD COLUMN identity_json TEXT",
        "ALTER TABLE targets ADD COLUMN identity_sha256 TEXT",
        """CREATE TABLE scanner_runs (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            work_unit_id TEXT REFERENCES work_units(id),
            run_epoch INTEGER NOT NULL,
            adapter_id TEXT NOT NULL,
            tool_id TEXT,
            tool_version TEXT,
            tool_sha256 TEXT,
            inputs_json TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK (outcome IN ('succeeded_findings','succeeded_clean','partial',
                'tool_error','timeout','cancelled','unsupported','unavailable','containment_unavailable',
                'not_authorized')),
            reason TEXT NOT NULL,
            coverage_json TEXT NOT NULL,
            evidence_ids_json TEXT NOT NULL,
            sandbox_profile_sha256 TEXT,
            snapshot_sha256 TEXT,
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX scanner_runs_assessment ON scanner_runs(assessment_id)",
        """CREATE TABLE findings (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            fingerprint TEXT NOT NULL,
            kind TEXT NOT NULL CHECK (kind IN ('scanner_observation','source_confirmed','suspected_vulnerability')),
            discipline TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
            path TEXT,
            start_line INTEGER,
            end_line INTEGER,
            cwe_claimed_json TEXT NOT NULL,
            cwe_json TEXT NOT NULL,
            cwe_status TEXT NOT NULL,
            cve_json TEXT NOT NULL,
            cvss_json TEXT,
            detail_json TEXT NOT NULL,
            first_seen_run TEXT NOT NULL REFERENCES scanner_runs(id),
            created_at TEXT NOT NULL,
            UNIQUE (assessment_id, fingerprint)
        )""",
        """CREATE TABLE finding_observations (
            finding_id TEXT NOT NULL REFERENCES findings(id),
            scanner_run_id TEXT NOT NULL REFERENCES scanner_runs(id),
            tool_rule TEXT NOT NULL,
            observation_sha256 TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            evidence_id TEXT,
            PRIMARY KEY (finding_id, scanner_run_id, observation_sha256)
        )""",
        """CREATE TABLE control_results (
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            scanner_run_id TEXT NOT NULL REFERENCES scanner_runs(id),
            check_id TEXT NOT NULL,
            path TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK (outcome IN ('pass','fail','observation')),
            detail TEXT NOT NULL,
            finding_id TEXT REFERENCES findings(id),
            evidence_id TEXT,
            PRIMARY KEY (assessment_id, scanner_run_id, check_id, path, detail)
        )""",
        """CREATE TABLE target_identity_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id TEXT NOT NULL REFERENCES targets(id),
            assessment_id TEXT,
            expected_sha256 TEXT,
            observed_sha256 TEXT,
            result TEXT NOT NULL CHECK (result IN ('verified','changed_refused')),
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
    ),
)


AI_SESSION_STATES = (
    "'AWAITING_APPROVAL','READY','RUNNING','WAITING_FOR_IMPORT','WAITING_FOR_APPROVAL','CANCELLED',"
    "'INTERRUPTED','FAILED','COMPLETED_WITH_LIMITATIONS'"
)

V5 = Migration(
    version=5,
    name="M4 AI sessions, disclosure policies, usage ledger and suspected AI findings",
    statements=(
        """CREATE TABLE ai_target_policies (
            target_id TEXT PRIMARY KEY REFERENCES targets(id),
            mode TEXT NOT NULL CHECK (mode IN ('disabled','public_code','authorized_private_code',
                'redacted_evidence_only')),
            retention TEXT NOT NULL CHECK (retention IN ('standard','zero_data_retention')),
            policy_json TEXT NOT NULL,
            policy_sha256 TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )""",
        f"""CREATE TABLE ai_sessions (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            target_id TEXT NOT NULL REFERENCES targets(id),
            depth TEXT NOT NULL CHECK (depth IN ('standard','deep')),
            provider TEXT NOT NULL CHECK (provider IN ('fake','manual','claude_code','anthropic_api')),
            routes_json TEXT NOT NULL,
            simulated INTEGER NOT NULL CHECK (simulated IN (0,1)),
            state TEXT NOT NULL CHECK (state IN ({AI_SESSION_STATES})),
            state_reason TEXT,
            snapshot_sha256 TEXT NOT NULL,
            policy_sha256 TEXT NOT NULL,
            config_sha256 TEXT NOT NULL,
            manifest_sha256 TEXT NOT NULL,
            manifest_evidence_id TEXT REFERENCES evidence(id),
            approved_manifest_sha256 TEXT,
            approved_by TEXT,
            approved_at TEXT,
            epoch INTEGER NOT NULL DEFAULT 0,
            executor_json TEXT,
            cancel_requested_at TEXT,
            challenge_planned INTEGER NOT NULL DEFAULT 0,
            limitations_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            finished_at TEXT
        )""",
        "CREATE INDEX ai_sessions_assessment ON ai_sessions(assessment_id)",
        """CREATE TABLE ai_work_units (
            session_id TEXT NOT NULL REFERENCES ai_sessions(id),
            unit_key TEXT NOT NULL,
            phase TEXT NOT NULL CHECK (phase IN ('architecture','threat_model','ai_review','challenge')),
            ordinal INTEGER NOT NULL,
            role TEXT NOT NULL,
            depends_on_json TEXT NOT NULL,
            input_json TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('PENDING','RUNNING','EXPORTED','SUCCEEDED','FAILED','REFUSED',
                'INVALID','SKIPPED')),
            attempts INTEGER NOT NULL DEFAULT 0,
            result_json TEXT,
            result_sha256 TEXT,
            error TEXT,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (session_id, unit_key)
        )""",
        """CREATE TABLE ai_requests (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES ai_sessions(id),
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            unit_key TEXT NOT NULL,
            attempt INTEGER NOT NULL,
            provider TEXT NOT NULL,
            billing_class TEXT NOT NULL CHECK (billing_class IN ('none','user_operated','subscription',
                'usage_credits','api_metered','unknown')),
            requested_model TEXT NOT NULL,
            effort TEXT NOT NULL,
            prompt_ref TEXT NOT NULL,
            prompt_sha256 TEXT NOT NULL,
            request_sha256 TEXT NOT NULL,
            transmitted_json TEXT NOT NULL,
            est_input_tokens INTEGER NOT NULL,
            est_output_tokens INTEGER NOT NULL,
            est_cost_usd TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('denied','sent','succeeded','refused','invalid_output',
                'model_mismatch','unavailable','failed','timeout','cancelled','unknown_outcome','exported',
                'imported')),
            reason TEXT,
            effective_models_json TEXT,
            provider_input_tokens INTEGER,
            provider_output_tokens INTEGER,
            provider_reported_cost_usd TEXT,
            provider_cost_basis TEXT,
            charged_estimate_usd TEXT NOT NULL,
            verified_billed_usd TEXT CHECK (verified_billed_usd IS NULL),
            process_json TEXT,
            request_evidence_id TEXT REFERENCES evidence(id),
            response_evidence_id TEXT REFERENCES evidence(id),
            created_at TEXT NOT NULL,
            finished_at TEXT
        )""",
        "CREATE INDEX ai_requests_session ON ai_requests(session_id)",
        "CREATE INDEX ai_requests_created ON ai_requests(created_at)",
        """CREATE TABLE ai_findings (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES ai_sessions(id),
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            fingerprint TEXT NOT NULL,
            stable_id TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('ai_suspected','source_supported','challenge_rejected',
                'rejected_invalid_evidence')),
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            proposed_severity TEXT NOT NULL CHECK (proposed_severity IN ('critical','high','medium','low','info')),
            confidence TEXT NOT NULL,
            path TEXT NOT NULL,
            start_line INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            cwe_claimed_json TEXT NOT NULL,
            cwe_json TEXT NOT NULL,
            cwe_status TEXT NOT NULL,
            requirements_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            corroborated_by_json TEXT NOT NULL,
            conflicts_json TEXT NOT NULL,
            challenge_json TEXT,
            cvss_json TEXT CHECK (cvss_json IS NULL),
            simulated INTEGER NOT NULL CHECK (simulated IN (0,1)),
            observations_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (session_id, fingerprint)
        )""",
        """CREATE TABLE ai_proposals (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES ai_sessions(id),
            unit_key TEXT NOT NULL,
            kind TEXT NOT NULL,
            description TEXT NOT NULL,
            requested_permissions_json TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('recorded_not_executed','denied_escalation')),
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE ai_exchanges (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES ai_sessions(id),
            direction TEXT NOT NULL CHECK (direction IN ('export','import')),
            bundle_nonce TEXT NOT NULL,
            file_sha256 TEXT NOT NULL,
            request_ids_json TEXT NOT NULL,
            declared_json TEXT,
            result TEXT NOT NULL CHECK (result IN ('exported','accepted','partially_accepted','refused')),
            reason TEXT,
            actor TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
    ),
)


V6 = Migration(
    version=6,
    name="M5 runtime environments, dynamic sessions, approvals, correlations; AI evidence basis",
    statements=(
        # AI findings: model agreement is its own status, never source support (M5 refinement).
        "PRAGMA writable_schema=ON",
        """UPDATE sqlite_schema SET sql = replace(sql, "'ai_suspected','source_supported'",
           "'ai_suspected','model_corroborated','source_supported'") WHERE type = 'table' AND name = 'ai_findings'""",
        BUMP_SCHEMA_VERSION,
        "PRAGMA writable_schema=OFF",
        "ALTER TABLE ai_findings ADD COLUMN runtime_evidence_json TEXT NOT NULL DEFAULT '[]'",
        """CREATE TABLE dynamic_sessions (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            target_id TEXT NOT NULL REFERENCES targets(id),
            state TEXT NOT NULL CHECK (state IN ('CREATED','PREPARING','READY','RUNNING','WAITING_FOR_APPROVAL',
                'CANCELLED','INTERRUPTED','FAILED','BLOCKED','COMPLETED','COMPLETED_WITH_LIMITATIONS')),
            state_reason TEXT,
            selected_policy TEXT NOT NULL CHECK (selected_policy IN ('P1','P2','P3','P4','P5')),
            provider TEXT NOT NULL,
            manifest_sha256 TEXT NOT NULL,
            manifest_json TEXT NOT NULL,
            runtime_spec_sha256 TEXT NOT NULL,
            runtime_spec_json TEXT NOT NULL,
            environment_id TEXT,
            epoch INTEGER NOT NULL DEFAULT 0,
            round INTEGER NOT NULL DEFAULT 0,
            executor_json TEXT,
            cancel_requested_at TEXT,
            limitations_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            finished_at TEXT
        )""",
        "CREATE INDEX dynamic_sessions_assessment ON dynamic_sessions(assessment_id)",
        """CREATE TABLE runtime_environments (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES dynamic_sessions(id),
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            environment_class TEXT NOT NULL CHECK (environment_class IN ('isolated_replica','staging','production',
                'macos_native')),
            isolation TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('planned','provisioning','baseline_recorded','in_use','resetting',
                'recovering','cleaning','cleaned','cleanup_failed','blocked')),
            state_reason TEXT,
            spec_sha256 TEXT NOT NULL,
            image_digests_json TEXT NOT NULL DEFAULT '{}',
            config_fingerprint TEXT,
            baseline_json TEXT,
            isolation_report_json TEXT,
            gateway_url TEXT,
            credentials_json TEXT,
            replica_json TEXT,
            last_verified_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE runtime_resources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            environment_id TEXT NOT NULL REFERENCES runtime_environments(id),
            kind TEXT NOT NULL CHECK (kind IN ('container','network','volume','image','process')),
            name TEXT NOT NULL,
            docker_id TEXT,
            labels_json TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            created_at TEXT,
            destroyed_at TEXT,
            verified_absent INTEGER NOT NULL DEFAULT 0 CHECK (verified_absent IN (0,1)),
            note TEXT
        )""",
        "CREATE INDEX runtime_resources_env ON runtime_resources(environment_id)",
        """CREATE TABLE runtime_identity_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            environment_id TEXT NOT NULL REFERENCES runtime_environments(id),
            action_id TEXT,
            expected_sha256 TEXT,
            observed_sha256 TEXT,
            result TEXT NOT NULL CHECK (result IN ('verified','changed_refused','stale_refused','unavailable')),
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE dynamic_actions (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES dynamic_sessions(id),
            seq INTEGER NOT NULL,
            round INTEGER NOT NULL,
            origin TEXT NOT NULL CHECK (origin IN ('baseline','proposal','validation','reproduction')),
            operation TEXT NOT NULL,
            parameters_json TEXT NOT NULL,
            procedure_sha256 TEXT NOT NULL,
            policy_level TEXT,
            risk_class TEXT,
            capability TEXT,
            decision TEXT NOT NULL CHECK (decision IN ('allowed','approval_required','denied')),
            decision_reason TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('PENDING','BLOCKED_APPROVAL','RUNNING','SUCCEEDED','FAILED',
                'DENIED','SKIPPED','CANCELLED')),
            hypothesis TEXT,
            proposal_json TEXT,
            approval_id TEXT,
            depends_on TEXT,
            result_json TEXT,
            evidence_ids_json TEXT NOT NULL DEFAULT '[]',
            error TEXT,
            created_at TEXT NOT NULL,
            finished_at TEXT
        )""",
        "CREATE INDEX dynamic_actions_session ON dynamic_actions(session_id, seq)",
        """CREATE TABLE dynamic_findings (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES dynamic_sessions(id),
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            stable_id TEXT NOT NULL,
            finding_class TEXT NOT NULL,
            location TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
            status TEXT NOT NULL CHECK (status IN ('observed','suspected','runtime_confirmed','refuted',
                'inconclusive')),
            validation_state TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            actions_json TEXT NOT NULL,
            production_applicability TEXT NOT NULL,
            correlations_json TEXT NOT NULL DEFAULT '[]',
            decision_note TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (session_id, finding_class, location)
        )""",
        """CREATE TABLE approval_requests (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES dynamic_sessions(id),
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            finding_id TEXT NOT NULL,
            action_id TEXT NOT NULL,
            request_json TEXT NOT NULL,
            binding_sha256 TEXT NOT NULL,
            nonce TEXT NOT NULL UNIQUE,
            state TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            superseded_by TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE approval_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            approval_id TEXT NOT NULL REFERENCES approval_requests(id),
            decision_json TEXT NOT NULL,
            decision TEXT NOT NULL,
            actor TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE approval_uses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            approval_id TEXT NOT NULL REFERENCES approval_requests(id),
            nonce TEXT NOT NULL,
            action_id TEXT NOT NULL,
            binding_sha256 TEXT NOT NULL,
            run_epoch INTEGER NOT NULL,
            started_at TEXT NOT NULL,
            UNIQUE (approval_id, nonce, action_id)
        )""",
        """CREATE TABLE correlations (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            correlation_json TEXT NOT NULL,
            basis TEXT NOT NULL,
            strength TEXT NOT NULL CHECK (strength IN ('strong','medium','weak')),
            created_at TEXT NOT NULL
        )""",
    ),
)


V7 = Migration(
    version=7,
    name="M7 governance: audit chain, dispositions, risk acceptance, remediation, release decisions, exports",
    statements=(
        """CREATE TABLE governance_audit (
            seq INTEGER PRIMARY KEY,
            created_at TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            assessment_id TEXT,
            target_id TEXT,
            subject TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            prev_sha256 TEXT NOT NULL,
            entry_sha256 TEXT NOT NULL UNIQUE
        )""",
        """CREATE TRIGGER governance_audit_append_only_u BEFORE UPDATE ON governance_audit
           BEGIN SELECT RAISE(ABORT, 'governance audit is append-only'); END""",
        """CREATE TRIGGER governance_audit_append_only_d BEFORE DELETE ON governance_audit
           BEGIN SELECT RAISE(ABORT, 'governance audit is append-only'); END""",
        """CREATE TABLE finding_dispositions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            finding_ref TEXT NOT NULL,
            disposition TEXT NOT NULL CHECK (disposition IN ('open','false_positive','fix_claimed','reopened')),
            reason TEXT NOT NULL,
            actor TEXT NOT NULL,
            audit_seq INTEGER NOT NULL REFERENCES governance_audit(seq),
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX finding_dispositions_ref ON finding_dispositions(assessment_id, finding_ref, id)",
        """CREATE TABLE risk_acceptances (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            target_id TEXT NOT NULL REFERENCES targets(id),
            target_identity_sha256 TEXT NOT NULL,
            refs_json TEXT NOT NULL,
            owner_identity TEXT NOT NULL,
            justification TEXT NOT NULL,
            compensating_controls_json TEXT NOT NULL,
            residual_risk TEXT NOT NULL,
            accepted_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            review_by TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('active','revoked')),
            policy_id TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            reviews_json TEXT NOT NULL DEFAULT '[]',
            revoked_at TEXT,
            revoked_by TEXT,
            revocation_reason TEXT,
            audit_seq INTEGER NOT NULL REFERENCES governance_audit(seq)
        )""",
        "CREATE INDEX risk_acceptances_target ON risk_acceptances(target_id, state)",
        """CREATE TABLE remediation_records (
            id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL REFERENCES targets(id),
            finding_ref TEXT NOT NULL,
            origin_assessment_id TEXT NOT NULL REFERENCES assessments(id),
            state TEXT NOT NULL CHECK (state IN ('fix_claimed','fixed_verified','verification_failed')),
            description TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (origin_assessment_id, finding_ref)
        )""",
        """CREATE TABLE remediation_verifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            remediation_id TEXT NOT NULL REFERENCES remediation_records(id),
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            result TEXT NOT NULL CHECK (result IN ('fixed_verified','still_present','inconclusive')),
            basis_json TEXT NOT NULL,
            audit_seq INTEGER NOT NULL REFERENCES governance_audit(seq),
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE release_decisions (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            decision TEXT NOT NULL CHECK (decision IN ('NOT_ASSESSED','NO-GO','INSUFFICIENT EVIDENCE',
                'CONDITIONAL GO','GO')),
            policy_id TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            policy_sha256 TEXT NOT NULL,
            inputs_sha256 TEXT NOT NULL,
            result_json TEXT NOT NULL,
            actor TEXT NOT NULL,
            audit_seq INTEGER NOT NULL REFERENCES governance_audit(seq),
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX release_decisions_assessment ON release_decisions(assessment_id, created_at)",
        """CREATE TABLE assessment_selections (
            assessment_id TEXT PRIMARY KEY REFERENCES assessments(id),
            group_id TEXT,
            role TEXT NOT NULL DEFAULT 'primary' CHECK (role IN ('primary','component','dependency','artifact',
                'container_image','documentation','related')),
            capabilities_json TEXT,
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX assessment_selections_group ON assessment_selections(group_id)",
        """CREATE TABLE report_exports (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            profile TEXT NOT NULL CHECK (profile IN ('private','shareable')),
            relpath TEXT NOT NULL,
            manifest_json TEXT NOT NULL,
            manifest_sha256 TEXT NOT NULL,
            audit_seq INTEGER NOT NULL REFERENCES governance_audit(seq),
            created_at TEXT NOT NULL
        )""",
    ),
)

#: M8 (2026-12-05): subscription-included API credits are a billing class of their own, kept apart from paid metered
#: usage (owner decision: consuming included credits is not authorization of additional expenditure), and the full
#: provider usage breakdown (cache, server tools, service tier, inference geography, speed) is recorded per request.
#: SQLite cannot widen a CHECK constraint in place, so the table is rebuilt; nothing references ai_requests.
V8 = Migration(
    version=8,
    name="M8 included API credits billing class and per-request usage breakdown",
    statements=(
        """CREATE TABLE ai_requests_v8 (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES ai_sessions(id),
            assessment_id TEXT NOT NULL REFERENCES assessments(id),
            unit_key TEXT NOT NULL,
            attempt INTEGER NOT NULL,
            provider TEXT NOT NULL,
            billing_class TEXT NOT NULL CHECK (billing_class IN ('none','user_operated','subscription',
                'usage_credits','api_metered','included_credits','unknown')),
            requested_model TEXT NOT NULL,
            effort TEXT NOT NULL,
            prompt_ref TEXT NOT NULL,
            prompt_sha256 TEXT NOT NULL,
            request_sha256 TEXT NOT NULL,
            transmitted_json TEXT NOT NULL,
            est_input_tokens INTEGER NOT NULL,
            est_output_tokens INTEGER NOT NULL,
            est_cost_usd TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('denied','sent','succeeded','refused','invalid_output',
                'model_mismatch','unavailable','failed','timeout','cancelled','unknown_outcome','exported',
                'imported')),
            reason TEXT,
            effective_models_json TEXT,
            provider_input_tokens INTEGER,
            provider_output_tokens INTEGER,
            provider_reported_cost_usd TEXT,
            provider_cost_basis TEXT,
            charged_estimate_usd TEXT NOT NULL,
            verified_billed_usd TEXT CHECK (verified_billed_usd IS NULL),
            process_json TEXT,
            request_evidence_id TEXT REFERENCES evidence(id),
            response_evidence_id TEXT REFERENCES evidence(id),
            created_at TEXT NOT NULL,
            finished_at TEXT,
            usage_json TEXT
        )""",
        """INSERT INTO ai_requests_v8 (
                id, session_id, assessment_id, unit_key, attempt, provider, billing_class, requested_model, effort,
                prompt_ref, prompt_sha256, request_sha256, transmitted_json, est_input_tokens,
                est_output_tokens, est_cost_usd, state, reason, effective_models_json,
                provider_input_tokens, provider_output_tokens, provider_reported_cost_usd,
                provider_cost_basis, charged_estimate_usd, verified_billed_usd, process_json,
                request_evidence_id, response_evidence_id, created_at, finished_at)
            SELECT
                id, session_id, assessment_id, unit_key, attempt, provider, billing_class, requested_model, effort,
                prompt_ref, prompt_sha256, request_sha256, transmitted_json, est_input_tokens,
                est_output_tokens, est_cost_usd, state, reason, effective_models_json,
                provider_input_tokens, provider_output_tokens, provider_reported_cost_usd,
                provider_cost_basis, charged_estimate_usd, verified_billed_usd, process_json,
                request_evidence_id, response_evidence_id, created_at, finished_at
            FROM ai_requests""",
        "DROP TABLE ai_requests",
        "ALTER TABLE ai_requests_v8 RENAME TO ai_requests",
        "CREATE INDEX ai_requests_session ON ai_requests(session_id)",
        "CREATE INDEX ai_requests_created ON ai_requests(created_at)",
    ),
)

#: M11 C2 (AC-M11-09): owner-approved replan amendments of an AI session (split or re-run of settled units). Each
#: amendment changes the disclosure manifest, so it needs a new approval bound to the new manifest hash.
#: M11 C3: session-independent AI finding identity (G-16) and the owner-declared deployment context of a target
#: (G-17). M11 C6: controlled deletion records (purged assessments keep their record; their evidence is quarantined).
V9 = Migration(
    version=9,
    name="M11 replan amendments, AI finding identities, deployment context, purge records",
    statements=(
        "ALTER TABLE ai_sessions ADD COLUMN replan_json TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE ai_findings ADD COLUMN identity_key TEXT",
        "ALTER TABLE targets ADD COLUMN deployment_context_json TEXT",
        """CREATE TABLE purged_assessments (
            assessment_id TEXT PRIMARY KEY REFERENCES assessments(id),
            quarantine_path TEXT NOT NULL,
            purged_at TEXT NOT NULL
        )""",
    ),
)

MIGRATIONS: tuple[Migration, ...] = (V1, V2, V3, V4, V5, V6, V7, V8, V9)
LATEST_VERSION = MIGRATIONS[-1].version

BOOKKEEPING = """CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
)"""


def applied_versions(conn: sqlite3.Connection) -> dict[int, str]:
    conn.execute(BOOKKEEPING)
    return {int(r[0]): str(r[1]) for r in conn.execute("SELECT version, checksum FROM schema_migrations")}


def current_version(conn: sqlite3.Connection) -> int:
    versions = applied_versions(conn)
    return max(versions) if versions else 0


def _has_user_tables(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT IN ('schema_migrations','sqlite_sequence')"
    ).fetchone()
    return int(row[0]) > 0


def backup_database(conn: sqlite3.Connection, backups_dir: Path, label: str) -> Path:
    ensure_private_dir(backups_dir)
    stamp = now_iso().replace(":", "").replace("-", "").replace("+", "Z")
    target = backups_dir / f"state-{label}-{stamp}.db"
    create_private_file(target, b"")  # 0600, exclusive, before SQLite opens it
    dest = sqlite3.connect(target)
    try:
        conn.backup(dest)
    finally:
        dest.close()
    return target


def migrate(
    conn: sqlite3.Connection,
    *,
    backups_dir: Path | None,
    migrations: tuple[Migration, ...] = MIGRATIONS,
    before_commit: Callable[[Migration], None] | None = None,
) -> list[int]:
    """Apply pending migrations. Returns the versions applied (empty when up to date)."""
    applied = applied_versions(conn)
    known = {m.version: m for m in migrations}
    for version, checksum in applied.items():
        if version not in known:
            raise StateCorruption(
                f"state database schema v{version} is newer than this SAFE build supports "
                f"(max v{migrations[-1].version}); upgrade SAFE instead of downgrading"
            )
        if known[version].checksum != checksum:
            raise StateCorruption(f"recorded migration v{version} does not match this build (checksum drift)")
    pending = [m for m in migrations if m.version not in applied]
    if not pending:
        return []
    if backups_dir is not None and _has_user_tables(conn):
        backup_database(conn, backups_dir, f"v{max(applied) if applied else 0}")
    done: list[int] = []
    for m in pending:
        with write_tx(conn):
            for stmt in m.statements:
                if stmt == BUMP_SCHEMA_VERSION:
                    v = int(conn.execute("PRAGMA schema_version").fetchone()[0])
                    conn.execute(f"PRAGMA schema_version={v + 1}")
                    continue
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (?,?,?,?)",
                (m.version, m.name, m.checksum, now_iso()),
            )
            if before_commit is not None:
                before_commit(m)
        done.append(m.version)
    return done
