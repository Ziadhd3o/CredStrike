"""
CredStrike - Result Storage & Audit Logging
Synthetic Password Auditing Lab

Phase 4 (Member 4): Persistent audit trail.

What this module provides:
- A local SQLite database (default: credstrike.db next to main.py) holding:
    * sessions      - one row per brute-force run, with metrics + final status
    * credentials   - every Username:Password pair recovered during a session
    * account_stats - per-account attempt / failure / success counters
    * events        - safety events (cooldowns, lockout signals, halts)
- Automatic capture of successful logins while CredAttack runs.
- A text report export for final reporting.
- An interactive viewer for the sessions already stored (main.py menu 4).

Passwords are stored in clear text because the database is the audit result;
the file is created with 0600 permissions on POSIX so only the owner can read
it. Use synthetic/lab targets only, and do not commit the database.

Set CREDSTRIKE_DB to override the database location.
"""

import os
import sqlite3
from datetime import datetime
from pathlib import Path
from threading import Lock

DEFAULT_DB_NAME = "credstrike.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at          TEXT    NOT NULL,
    finished_at         TEXT,
    service             TEXT    NOT NULL,
    target              TEXT    NOT NULL,
    port                INTEGER NOT NULL,
    usernames           TEXT    NOT NULL DEFAULT '',
    wordlist            TEXT    NOT NULL DEFAULT '',
    threads             INTEGER NOT NULL DEFAULT 1,
    min_delay           REAL    NOT NULL DEFAULT 0,
    cooldown            REAL    NOT NULL DEFAULT 0,
    failure_threshold   INTEGER NOT NULL DEFAULT 0,
    status              TEXT    NOT NULL DEFAULT 'running',
    attempts            INTEGER NOT NULL DEFAULT 0,
    failures            INTEGER NOT NULL DEFAULT 0,
    successes           INTEGER NOT NULL DEFAULT 0,
    credentials_found   INTEGER NOT NULL DEFAULT 0,
    elapsed             REAL    NOT NULL DEFAULT 0,
    halt_reason         TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS credentials (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    captured_at TEXT    NOT NULL,
    username    TEXT    NOT NULL,
    password    TEXT    NOT NULL,
    service     TEXT    NOT NULL DEFAULT '',
    target      TEXT    NOT NULL DEFAULT '',
    port        INTEGER NOT NULL DEFAULT 0,
    UNIQUE (session_id, username, password)
);

CREATE TABLE IF NOT EXISTS account_stats (
    session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    username    TEXT    NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    failures    INTEGER NOT NULL DEFAULT 0,
    successes   INTEGER NOT NULL DEFAULT 0,
    locked      INTEGER NOT NULL DEFAULT 0,
    abandoned   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (session_id, username)
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    created_at  TEXT    NOT NULL,
    level       TEXT    NOT NULL DEFAULT 'info',
    message     TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_credentials_session ON credentials(session_id);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
"""


def default_db_path():
    """Database location: CREDSTRIKE_DB, else credstrike.db beside main.py."""

    override = os.environ.get("CREDSTRIKE_DB")

    if override:
        return Path(override).expanduser()

    return Path(__file__).resolve().parent.parent / DEFAULT_DB_NAME


def now_string():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class AuditLog:
    """
    Thread-safe SQLite audit trail.

    A single connection is shared behind a lock; login attempts are logged from
    worker threads while the main thread finalises the session.
    """

    def __init__(self, db_path=None):

        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.db_path = self.db_path.expanduser()

        if self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._ensure_database_file()

        self._lock = Lock()
        self._db = sqlite3.connect(
            str(self.db_path),
            timeout=10,
            check_same_thread=False,
        )
        self._db.row_factory = sqlite3.Row

        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA)
        self._db.commit()

        self._restrict_permissions()

    def _ensure_database_file(self):
        """Create the database file with 0600 before SQLite opens it."""

        if self.db_path.exists():
            return

        try:
            os.close(
                os.open(str(self.db_path), os.O_CREAT | os.O_WRONLY, 0o600)
            )
        except OSError:
            pass    # SQLite will surface a clearer error when it connects

    def _restrict_permissions(self):
        """
        Best effort 0600 on the database and its WAL sidecars on POSIX, so the
        stored credentials stay readable only by the owner. SQLite creates the
        -wal/-shm files with the process umask, so they need explicit chmod.
        """

        for path in (
            self.db_path,
            Path(str(self.db_path) + "-wal"),
            Path(str(self.db_path) + "-shm"),
        ):
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def close(self):

        with self._lock:
            self._db.close()

    # ----------------------------------------------------------- write side

    def start_session(self, config, safety_config=None):
        """Insert a 'running' session row and return its id."""

        with self._lock, self._db:

            cursor = self._db.execute(
                """
                INSERT INTO sessions (
                    started_at, service, target, port, usernames, wordlist,
                    threads, min_delay, cooldown, failure_threshold, status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running')
                """,
                (
                    now_string(),
                    config.service,
                    config.target,
                    int(config.port),
                    ", ".join(config.usernames),
                    str(config.wordlist_path),
                    int(config.threads),
                    float(getattr(safety_config, "min_delay", 0.0)),
                    float(getattr(safety_config, "cooldown", 0.0)),
                    int(getattr(safety_config, "failure_threshold", 0)),
                ),
            )

            return int(cursor.lastrowid)

    def record_credential(self, session_id, username, password,
                          service="", target="", port=0):
        """Store a recovered pair immediately, so a crash cannot lose it."""

        with self._lock, self._db:

            self._db.execute(
                """
                INSERT INTO credentials (
                    session_id, captured_at, username, password,
                    service, target, port
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (session_id, username, password) DO NOTHING
                """,
                (
                    int(session_id),
                    now_string(),
                    username,
                    password,
                    service,
                    target,
                    int(port),
                ),
            )

    def finish_session(self, session_id, status="completed", attempts=0,
                       failures=0, successes=0, found=0, elapsed=0.0,
                       halt_reason="", account_stats=None, events=None):
        """Close a session and store final metrics, per-account stats, events."""

        account_stats = account_stats or []
        events = events or []

        with self._lock, self._db:

            self._db.execute(
                """
                UPDATE sessions SET
                    finished_at = ?,
                    status = ?,
                    attempts = ?,
                    failures = ?,
                    successes = ?,
                    credentials_found = ?,
                    elapsed = ?,
                    halt_reason = ?
                WHERE id = ?
                """,
                (
                    now_string(),
                    status,
                    int(attempts),
                    int(failures),
                    int(successes),
                    int(found),
                    float(elapsed),
                    halt_reason,
                    int(session_id),
                ),
            )

            if account_stats:
                self._db.executemany(
                    """
                    INSERT INTO account_stats (
                        session_id, username, attempts, failures,
                        successes, locked, abandoned
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (session_id, username) DO UPDATE SET
                        attempts = excluded.attempts,
                        failures = excluded.failures,
                        successes = excluded.successes,
                        locked = excluded.locked,
                        abandoned = excluded.abandoned
                    """,
                    [
                        (
                            int(session_id),
                            row["username"],
                            int(row.get("attempts", 0)),
                            int(row.get("failures", 0)),
                            int(row.get("successes", 0)),
                            1 if row.get("locked") else 0,
                            1 if row.get("abandoned") else 0,
                        )
                        for row in account_stats
                    ],
                )

            if events:
                self._db.executemany(
                    """
                    INSERT INTO events (session_id, created_at, level, message)
                    VALUES (?, ?, ?, ?)
                    """,
                    [
                        (
                            int(session_id),
                            event.get("created_at") or now_string(),
                            event.get("level", "info"),
                            event.get("message", ""),
                        )
                        for event in events
                    ],
                )

    def abort_session(self, session_id, error, elapsed=0.0):
        """Mark a session failed (the run raised before finishing normally)."""

        with self._lock, self._db:

            self._db.execute(
                """
                UPDATE sessions SET
                    finished_at = ?,
                    status = 'failed',
                    elapsed = ?,
                    halt_reason = ?
                WHERE id = ?
                """,
                (now_string(), float(elapsed), str(error), int(session_id)),
            )

    # ------------------------------------------------------------ read side

    def session(self, session_id):
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM sessions WHERE id = ?", (int(session_id),)
            ).fetchone()
        return dict(row) if row else None

    def sessions(self, limit=20):
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM sessions ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [dict(row) for row in rows]

    def credentials_for(self, session_id):
        with self._lock:
            rows = self._db.execute(
                """
                SELECT * FROM credentials
                WHERE session_id = ?
                ORDER BY username, id
                """,
                (int(session_id),),
            ).fetchall()
        return [dict(row) for row in rows]

    def accounts_for(self, session_id):
        with self._lock:
            rows = self._db.execute(
                """
                SELECT * FROM account_stats
                WHERE session_id = ?
                ORDER BY username
                """,
                (int(session_id),),
            ).fetchall()
        return [dict(row) for row in rows]

    def events_for(self, session_id):
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM events WHERE session_id = ? ORDER BY id",
                (int(session_id),),
            ).fetchall()
        return [dict(row) for row in rows]

    # -------------------------------------------------------------- reports

    def export_report(self, session_id, path):
        """Write a human-readable text report for one session."""

        session = self.session(session_id)

        if session is None:
            raise ValueError(f"Session not found: {session_id}")

        credentials = self.credentials_for(session_id)
        accounts = self.accounts_for(session_id)
        events = self.events_for(session_id)

        line = "=" * 62
        lines = [
            line,
            "            CREDSTRIKE SESSION REPORT",
            line,
            f"{'Session ID':18}: {session['id']}",
            f"{'Service':18}: {session['service']}",
            f"{'Target':18}: {session['target']}:{session['port']}",
            f"{'Usernames':18}: {session['usernames']}",
            f"{'Wordlist':18}: {session['wordlist']}",
            f"{'Threads':18}: {session['threads']}",
            f"{'Started':18}: {session['started_at']}",
            f"{'Finished':18}: {session['finished_at'] or '-'}",
            f"{'Status':18}: {session['status']}",
            f"{'Attempts':18}: {session['attempts']}",
            f"{'Failures':18}: {session['failures']}",
            f"{'Successes':18}: {session['successes']}",
            f"{'Elapsed':18}: {session['elapsed']:.2f}s",
            f"{'Rate control':18}: {session['min_delay']:.2f}s delay, "
            f"{session['cooldown']:.1f}s cooldown after "
            f"{session['failure_threshold']} failure(s)",
        ]

        if session["halt_reason"]:
            lines.append(f"{'Halted':18}: {session['halt_reason']}")

        lines.append("")
        lines.append("-" * 62)
        lines.append(f"RECOVERED CREDENTIALS ({len(credentials)})")
        lines.append("-" * 62)

        if credentials:
            for credential in credentials:
                lines.append(
                    f"  {credential['username']}:{credential['password']}"
                    f"   (captured {credential['captured_at']})"
                )
        else:
            lines.append("  none")

        lines.append("")
        lines.append("-" * 62)
        lines.append("ACCOUNT METRICS")
        lines.append("-" * 62)

        if accounts:
            lines.append(
                f"  {'Username':20} {'Tries':>6} {'Fails':>6} "
                f"{'OK':>4}  Flags"
            )
            for account in accounts:
                flags = []

                if account["locked"]:
                    flags.append("lockout")
                if account["abandoned"]:
                    flags.append("abandoned")

                lines.append(
                    f"  {account['username']:20} {account['attempts']:>6} "
                    f"{account['failures']:>6} {account['successes']:>4}  "
                    f"{', '.join(flags) or '-'}"
                )
        else:
            lines.append("  none")

        lines.append("")
        lines.append("-" * 62)
        lines.append("SAFETY EVENTS")
        lines.append("-" * 62)

        if events:
            for event in events:
                lines.append(
                    f"  [{event['created_at']}] {event['level'].upper():8} "
                    f"{event['message']}"
                )
        else:
            lines.append("  none")

        lines.append(line)

        output_file = Path(path)
        output_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        return output_file


def show_session(audit, session_id):
    """Print a stored session (metrics, credentials, events)."""

    session = audit.session(session_id)

    if session is None:
        print("[-] Session not found.")
        return

    print("\n" + "=" * 58)
    print(f"  SESSION {session['id']}  ({session['status']})")
    print("=" * 58)
    print(f"{'Target':16}: {session['target']}:{session['port']} ({session['service']})")
    print(f"{'Usernames':16}: {session['usernames']}")
    print(f"{'Wordlist':16}: {session['wordlist']}")
    print(f"{'Started':16}: {session['started_at']}")
    print(f"{'Finished':16}: {session['finished_at'] or '-'}")
    print(f"{'Threads':16}: {session['threads']}")
    print(f"{'Attempts':16}: {session['attempts']}")
    print(f"{'Failures':16}: {session['failures']}")
    print(f"{'Successes':16}: {session['successes']}")
    print(f"{'Elapsed':16}: {session['elapsed']:.2f}s")

    if session["halt_reason"]:
        print(f"{'Halted':16}: {session['halt_reason']}")

    credentials = audit.credentials_for(session_id)

    print("\n" + "-" * 58)
    print(f"RECOVERED CREDENTIALS ({len(credentials)})")
    print("-" * 58)

    if credentials:
        for credential in credentials:
            print(f"  {credential['username']}:{credential['password']}")
    else:
        print("  none")

    accounts = audit.accounts_for(session_id)

    print("\n" + "-" * 58)
    print("ACCOUNT METRICS")
    print("-" * 58)

    if accounts:
        for account in accounts:
            flags = []

            if account["locked"]:
                flags.append("lockout")
            if account["abandoned"]:
                flags.append("abandoned")

            print(
                f"  {account['username']:20} tries={account['attempts']:<4} "
                f"fails={account['failures']:<4} ok={account['successes']:<3} "
                f"{', '.join(flags)}"
            )
    else:
        print("  none")

    events = audit.events_for(session_id)

    print("\n" + "-" * 58)
    print("SAFETY EVENTS")
    print("-" * 58)

    if events:
        for event in events:
            print(f"  [{event['created_at']}] {event['message']}")
    else:
        print("  none")

    print("=" * 58)


def main():
    """Interactive audit history browser (main.py menu 4)."""

    print("\n" + "=" * 58)
    print("          CREDSTRIKE AUDIT HISTORY")
    print("=" * 58)

    try:
        audit = AuditLog()
    except sqlite3.Error as error:
        print(f"[-] Could not open the audit database: {error}")
        return

    print(f"[*] Database: {audit.db_path.resolve()}")

    sessions = audit.sessions(20)

    if not sessions:
        print("\n[-] No sessions recorded yet. Run an audit first.")
        audit.close()
        return

    print(
        f"\n  {'ID':>4}  {'Started':19}  {'Service':7}  "
        f"{'Target':24}  {'Status':9}  {'Tries':>6}  {'Creds':>5}"
    )
    print("  " + "-" * 82)

    for session in sessions:
        print(
            f"  {session['id']:>4}  {session['started_at']:19}  "
            f"{session['service']:7}  "
            f"{(session['target'] + ':' + str(session['port'])):24}  "
            f"{session['status']:9}  {session['attempts']:>6}  "
            f"{session['credentials_found']:>5}"
        )

    while True:

        raw = input(
            "\n[?] Session ID to inspect (blank to return to the menu): "
        ).strip()

        if not raw:
            break

        if not raw.isdigit() or audit.session(int(raw)) is None:
            print("[-] Unknown session ID.")
            continue

        session_id = int(raw)
        show_session(audit, session_id)

        answer = input(
            "\n[?] Export this session to a text report? [y/N]: "
        ).strip().lower()

        if answer in ("y", "yes"):

            default_name = f"credstrike_report_{session_id}.txt"
            filename = input(
                f"[?] Output filename (default {default_name}): "
            ).strip()

            if not filename:
                filename = default_name

            if not filename.lower().endswith(".txt"):
                filename += ".txt"

            try:
                path = audit.export_report(session_id, filename)
            except (OSError, ValueError) as error:
                print(f"[-] Export failed: {error}")
            else:
                print(f"[+] Report written to {path.resolve()}")

    audit.close()


if __name__ == "__main__":
    main()
