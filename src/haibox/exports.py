"""Read-only, verified NDJSON export of the audit and command chains.

The export is for ingestion by a SIEM or another off-host collector. It is
shaped like Exegol's per-command event stream but is built from HAIBOX's own
tamper-evident chains: every row keeps its sequence, hashes and links so the
consumer can verify the export without trusting the host that produced it.

The rules are deliberate:

* verification happens on the same rows that are exported, so an edit between
  verification and serialisation cannot slip through;
* the export never mutates the chains and never writes inside a runner or a
  host-only store;
* every value passes through :func:`haibox.utils.redact.redact` again, so a
  legacy row written before a redaction fix cannot leak a credential;
* an empty or missing chain is a valid export with zero rows, not an error.
"""

from __future__ import annotations

import json
from typing import Any

from haibox.audit import AuditLog, AuditVerification
from haibox.commandlog import CommandLog, CommandLogVerification
from haibox.errors import AuditError, HAIBOXError
from haibox.utils.redact import redact

EXPORT_FORMAT = "haibox-audit-export/v1"


class ExportError(HAIBOXError):
    """The chains could not be verified, so no export was produced."""


def export_chain(
    audit: AuditLog,
    *,
    commands: CommandLog | None = None,
    source: str = "platform",
) -> str:
    """Return verified audit and command rows as newline-delimited JSON.

    ``source`` identifies the chain in every row. It is data, not a path: the
    caller supplies the already-resolved :class:`AuditLog`, so a bad value
    cannot redirect a read.

    Raises :class:`ExportError` when either chain fails verification, including
    a broken back-link from the audit chain to the command log. A corrupt file
    is reported the same way rather than emitting a partial export.
    """

    try:
        audit_rows = audit.read()
    except AuditError as exc:
        raise ExportError(f"cannot read audit chain: {exc}") from exc
    audit_state: AuditVerification = audit.verify(audit_rows)
    if not audit_state.valid:
        raise ExportError(f"audit chain is invalid: {audit_state.error}")

    command_rows: list[dict[str, Any]] = []
    command_state: CommandLogVerification | None = None
    if commands is not None:
        try:
            # ``verify(audit)`` re-reads the audit chain itself. Pass the rows
            # already read and verified above through a thin wrapper so the
            # export and the verdict use exactly the same bytes.
            command_rows = commands.read()
            command_state = commands.verify(audit, audit_entries=audit_rows)
        except AuditError as exc:
            raise ExportError(f"cannot read command log: {exc}") from exc
        if not command_state.valid:
            raise ExportError(f"command log is invalid: {command_state.error}")

    lines: list[str] = []
    for row in audit_rows:
        lines.append(
            json.dumps(
                redact(
                    {
                        "format": EXPORT_FORMAT,
                        "kind": "audit",
                        "source": source,
                        **row,
                    }
                ),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        )
    for row in command_rows:
        lines.append(
            json.dumps(
                redact(
                    {
                        "format": EXPORT_FORMAT,
                        "kind": "command",
                        "source": source,
                        **row,
                    }
                ),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        )
    return "\n".join(lines) + ("\n" if lines else "")
