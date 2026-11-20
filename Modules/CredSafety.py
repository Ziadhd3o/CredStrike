"""
CredStrike - Rate Limiting & Lockout Protection Engine
Synthetic Password Auditing Lab

Phase 3 (Member 3): Safety layer for the authentication audit.

What this module provides:
- Global request pacing: a shared minimum interval between login attempts,
  enforced across every worker thread (not just a per-thread sleep), plus
  optional random jitter so the traffic pattern is not perfectly uniform.
- Consecutive-failure counters: after N failures in a row for an account the
  engine pauses all attempts ("cooldown") and increases the pacing delay
  ("backoff") before resuming at a slower rate.
- Lockout detection: failure text returned by the target is scanned for
  lockout / throttling / firewall indicators. A hit immediately disables
  further attempts for that account and can halt the whole audit.
- A global failure ceiling ("circuit breaker") for the entire run.

The engine implements the SafetyHook contract used by Modules/CredAttack.py
(before_attempt / after_attempt / should_stop), so CredAttack needs no
knowledge of the policies implemented here. Configure it interactively via
main() (main.py menu option 2) or construct it directly:

    from Modules.CredSafety import SafetyConfig, SafetyEngine
    engine = SafetyEngine(SafetyConfig(min_delay=2.0, failure_threshold=4))

Only test systems and accounts you are explicitly authorized to test.
Use synthetic/lab targets. Rate limiting reduces, but does not eliminate,
the risk of tripping real lockout protections.
"""

from dataclasses import dataclass, replace
from datetime import datetime
from random import uniform
from threading import Lock
from time import monotonic, sleep

# Substrings that, when present in a target's failure message, suggest the
# account is locked, the source IP is being throttled, or a WAF/firewall has
# started interfering with the audit.
LOCKOUT_INDICATORS = (
    "too many authentication failures",
    "too many failed",
    "too many attempts",
    "too many login",
    "too many connections",
    "account locked",
    "account is locked",
    "locked out",
    "temporarily blocked",
    "temporarily locked",
    "temporarily disabled",
    "user is disabled",
    "access denied for",
    "blocked due to",
    "rate limit",
    "rate-limit",
    "captcha",
    "try again later",
    "banned",
    "suspicious activity",
)

# Only scan the beginning of a response body; keeps detection cheap and avoids
# false positives from long HTML pages that merely mention "captcha" in a link.
DETAIL_SCAN_LIMIT = 400

# Length of a single sleep slice while waiting for a pacing slot. Short slices
# let workers notice a halt prompt promptly instead of sleeping through it.
PACE_SLICE = 0.2


def looks_like_lockout(detail):
    """Return True when a target's failure text contains a lockout indicator."""

    if not detail:
        return False

    text = str(detail).lower()[:DETAIL_SCAN_LIMIT]
    return any(indicator in text for indicator in LOCKOUT_INDICATORS)


@dataclass
class SafetyConfig:
    """Tunable rate-limiting / lockout-protection thresholds."""

    # Pacing
    min_delay: float = 1.0          # seconds between attempts, shared by all threads
    max_delay: float = 30.0         # upper bound for backoff growth (0 = no cap)
    jitter: float = 0.25            # extra random 0..jitter seconds per attempt
    backoff_factor: float = 2.0     # delay multiplier applied after a cooldown

    # Consecutive-failure handling
    failure_threshold: int = 5      # consecutive failures before a cooldown
    cooldown: float = 15.0          # pause duration in seconds
    max_cooldowns: int = 0          # cooldowns per account before giving up (0 = unlimited)

    # Lockout handling
    halt_on_lockout: bool = True    # halt the audit on the first lockout signal
    lockout_threshold: int = 2      # accounts showing lockout signs before halting
                                    # (used when halt_on_lockout is False)

    # Global circuit breaker
    max_total_failures: int = 0     # 0 = unlimited
    abandon_on_success: bool = True # stop testing an account once valid creds are found


DEFAULT_CONFIG = SafetyConfig()


class AuditHalted(Exception):
    """Raised by SafetyEngine.before_attempt() once the audit has been halted."""


class SafetyEngine:
    """
    Thread-safe implementation of the CredAttack SafetyHook contract.

    All worker threads share one engine instance, which is what makes the
    pacing global: only one attempt may start per pacing interval regardless
    of how many threads were launched.
    """

    def __init__(self, config=None):

        self.config = replace(config) if config is not None else SafetyConfig()

        self._lock = Lock()

        self._delay = max(self.config.min_delay, 0.0)
        self._next_allowed = 0.0
        self._pause_until = 0.0

        self._halted = False
        self._halt_reason = ""

        self._consecutive_failures = {}
        self._cooldowns = {}
        self._locked_accounts = set()
        self._skipped_accounts = set()

        # Safety events for the Phase 4 audit log: list of
        # {"created_at", "level", "message"} dicts, filled as the run happens.
        self.events = []

        self.attempts = 0
        self.failures = 0
        self.successes = 0
        self.cooldowns = 0
        self.pacing_wait = 0.0

    # ------------------------------------------------------------------ hook

    def before_attempt(self, username=None):
        """
        Block until this attempt is allowed to start.

        Raises AuditHalted if the audit has already been stopped, including
        while this caller was waiting for its pacing slot.
        """

        while True:

            with self._lock:

                if self._halted:
                    raise AuditHalted(self._halt_reason)

                now = monotonic()
                wait = max(self._next_allowed, self._pause_until) - now

                if wait <= 0.0:
                    interval = max(self._delay, 0.0)
                    if self.config.jitter > 0:
                        interval += uniform(0.0, self.config.jitter)
                    self._next_allowed = now + interval
                    return

            slice_length = min(wait, PACE_SLICE)
            sleep(slice_length)

            with self._lock:
                self.pacing_wait += slice_length

    def after_attempt(self, success, username=None, detail=None):
        """Record the outcome and apply cooldown / backoff / halt policies."""

        messages = []
        now = monotonic()

        with self._lock:

            self.attempts += 1

            if success:
                self.successes += 1
                self._consecutive_failures[username] = 0
                self._delay = max(self.config.min_delay, 0.0)

                if (
                    self.config.abandon_on_success
                    and username
                    and username not in self._skipped_accounts
                ):
                    self._skipped_accounts.add(username)
                    messages.append(
                        f"[*] Valid credentials for '{username}' - "
                        "skipping its remaining attempts"
                    )

            else:
                self.failures += 1
                streak = self._consecutive_failures.get(username, 0) + 1
                self._consecutive_failures[username] = streak

                if looks_like_lockout(detail):
                    self._locked_accounts.add(username)
                    self._skipped_accounts.add(username)
                    messages.append(
                        f"[!] Lockout/firewall indicator for '{username}': {detail}"
                    )

                    if (
                        self.config.halt_on_lockout
                        or len(self._locked_accounts) >= max(self.config.lockout_threshold, 1)
                    ):
                        self._halt(
                            f"lockout protection detected on account '{username}'"
                        )
                        messages.append(f"[x] Audit halted: {self._halt_reason}")

                elif streak >= max(self.config.failure_threshold, 1):
                    self._consecutive_failures[username] = 0
                    count = self._cooldowns.get(username, 0) + 1
                    self._cooldowns[username] = count

                    if self.config.max_cooldowns and count > self.config.max_cooldowns:
                        self._skipped_accounts.add(username)
                        messages.append(
                            f"[!] '{username}' still failing after {count - 1} "
                            "cooldown(s) - abandoning this account"
                        )
                    else:
                        self.cooldowns += 1
                        self._pause_until = max(
                            self._pause_until, now + max(self.config.cooldown, 0.0)
                        )
                        self._next_allowed = max(self._next_allowed, self._pause_until)

                        cap = (
                            self.config.max_delay
                            if self.config.max_delay > 0
                            else float("inf")
                        )
                        self._delay = min(
                            cap,
                            max(self._delay, 0.25)
                            * max(self.config.backoff_factor, 1.0),
                        )

                        messages.append(
                            f"[!] {streak} consecutive failure(s) for '{username}' - "
                            f"pausing {self.config.cooldown:.1f}s, "
                            f"pacing delay now {self._delay:.2f}s"
                        )

                if (
                    self.config.max_total_failures
                    and self.failures >= self.config.max_total_failures
                ):
                    self._halt(
                        f"global failure limit reached ({self.failures} failures)"
                    )
                    messages.append(f"[x] Audit halted: {self._halt_reason}")

        for message in messages:
            print(message)
            self._record_event(message)

    def _record_event(self, message):
        """Store a safety event for the Phase 4 audit log."""

        if message.startswith("[x]"):
            level = "halt"
        elif message.startswith("[!]"):
            level = "warning"
        else:
            level = "info"

        event = {
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "level": level,
            "message": message,
        }

        with self._lock:
            self.events.append(event)

    def should_stop(self):
        return self._halted

    def should_skip(self, username=None):
        """True when this account must no longer be tested (locked / abandoned)."""

        return username in self._skipped_accounts

    # --------------------------------------------------------------- helpers

    def _halt(self, reason):
        """Mark the audit as halted. Callers must hold self._lock."""

        if self._halted:
            return

        self._halted = True
        self._halt_reason = reason

    @property
    def halt_reason(self):
        return self._halt_reason

    @property
    def locked_accounts(self):
        return sorted(self._locked_accounts)

    def summary_lines(self):
        """Human-readable safety report, printed by CredAttack's summary."""

        with self._lock:

            lines = [
                f"{'Safety engine':20}: active "
                f"(base delay {self.config.min_delay:.2f}s, "
                f"current {self._delay:.2f}s, "
                f"cooldown {self.config.cooldown:.2f}s)",
                f"{'Attempts tracked':20}: {self.attempts}",
                f"{'Cooldowns triggered':20}: {self.cooldowns}",
                f"{'Time spent pacing':20}: {self.pacing_wait:.2f}s (thread-s)",
            ]

            if self._locked_accounts:
                lines.append(
                    f"{'Lockout signals':20}: {', '.join(sorted(self._locked_accounts))}"
                )

            if self._skipped_accounts:
                lines.append(
                    f"{'Accounts abandoned':20}: {', '.join(sorted(self._skipped_accounts))}"
                )

            if self._halted:
                lines.append(f"{'Halted':20}: {self._halt_reason}")
            else:
                lines.append(f"{'Halted':20}: no")

            return lines


def describe_config(config):
    """Return 'Label: value' lines for a SafetyConfig (used by the CLI)."""

    labels = (
        ("min_delay", "Minimum delay between attempts (seconds)"),
        ("max_delay", "Maximum delay under backoff (seconds, 0 = no cap)"),
        ("jitter", "Random jitter added per attempt (seconds)"),
        ("backoff_factor", "Backoff multiplier after a cooldown"),
        ("failure_threshold", "Consecutive failures before a cooldown"),
        ("cooldown", "Cooldown pause duration (seconds)"),
        ("max_cooldowns", "Cooldowns per account before giving up (0 = unlimited)"),
        ("lockout_threshold", "Accounts showing lockout signs before halting"),
        ("max_total_failures", "Global failure limit (0 = unlimited)"),
        ("halt_on_lockout", "Halt immediately on a lockout signal"),
        ("abandon_on_success", "Stop testing an account once creds are found"),
    )

    return [f"{label}: {getattr(config, attr)}" for attr, label in labels]


# Editable settings for the interactive configuration screen.
# (attribute, label, type, minimum)
EDITABLE_FIELDS = (
    ("min_delay", "Minimum delay between attempts (seconds)", float, 0.0),
    ("max_delay", "Maximum delay under backoff (0 = no cap)", float, 0.0),
    ("jitter", "Random jitter per attempt (seconds)", float, 0.0),
    ("backoff_factor", "Backoff multiplier after a cooldown", float, 1.0),
    ("failure_threshold", "Consecutive failures before a cooldown", int, 1),
    ("cooldown", "Cooldown pause duration (seconds)", float, 0.0),
    ("max_cooldowns", "Cooldowns per account before giving up (0 = unlimited)", int, 0),
    ("lockout_threshold", "Accounts showing lockout signs before halting", int, 1),
    ("max_total_failures", "Global failure limit (0 = unlimited)", int, 0),
    ("halt_on_lockout", "Halt immediately on a lockout signal", bool, None),
    ("abandon_on_success", "Stop testing an account once creds are found", bool, None),
)


def get_number(message, default, kind=float, minimum=0.0):
    """Prompt until the user enters a number >= minimum (blank keeps default)."""

    while True:

        raw = input(f"{message} (default {default}): ").strip()

        if not raw:
            return default

        try:
            value = kind(raw)
        except ValueError:
            print("[-] Invalid number.")
            continue

        if value < minimum:
            print(f"[-] Must be greater than or equal to {minimum}.")
            continue

        return value


def get_yes_no(message, default):
    """Prompt for a yes/no answer (blank keeps default)."""

    while True:

        raw = input(f"{message} [{'Y/n' if default else 'y/N'}]: ").strip().lower()

        if not raw:
            return default

        if raw in ("y", "yes"):
            return True

        if raw in ("n", "no"):
            return False

        print("[-] Please answer yes or no.")


def main():
    """Interactive editor for the Phase 3 safety defaults (no files written)."""

    global DEFAULT_CONFIG

    print("\n" + "=" * 45)
    print("   CREDSTRIKE RATE LIMIT & LOCKOUT SETTINGS")
    print("=" * 45)
    print("\nThese settings pace the audit and stop it before an")
    print("account lockout or firewall ban is likely to occur.")
    print("They are used by the next brute-force run (menu 3).\n")

    while True:

        print("Current safety settings:")

        for index, (attr, label, _kind, _minimum) in enumerate(EDITABLE_FIELDS, start=1):
            print(f"  [{index:>2}] {label}: {getattr(DEFAULT_CONFIG, attr)}")

        print("\n  [r] Restore defaults")
        print("  [b] Back")

        choice = input("[?] Edit setting: ").strip().lower()

        if choice in ("b", ""):
            break

        if choice == "r":
            DEFAULT_CONFIG = SafetyConfig()
            print("[+] Defaults restored.")
            continue

        if not choice.isdigit() or not 1 <= int(choice) <= len(EDITABLE_FIELDS):
            print("[-] Invalid choice.")
            continue

        attr, label, kind, minimum = EDITABLE_FIELDS[int(choice) - 1]
        current = getattr(DEFAULT_CONFIG, attr)

        if kind is bool:
            value = get_yes_no(f"[?] {label}?:", current)
        else:
            value = get_number(f"[?] {label}", current, kind=kind, minimum=minimum)

        setattr(DEFAULT_CONFIG, attr, value)
        print(f"[+] {label} set to {value}.")


if __name__ == "__main__":
    main()
