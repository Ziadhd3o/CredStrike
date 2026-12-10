# ⚔️ CredStrike

### Multi-Threaded Password Auditing Toolkit for Synthetic Lab Environments

CredStrike is a modular, menu-driven Python security tool designed to perform password auditing and authentication testing in controlled lab environments.

It combines four essential phases of a password audit into one framework:

1. **Smart Wordlist Generation** – Builds targeted password wordlists using profile-based information and mutation techniques.
2. **Multi-Protocol Authentication Testing** – Performs concurrent authentication testing against SSH, FTP, and HTTP login services.
3. **Safety & Lockout Protection** – Implements global rate limiting, randomized delays, cooldowns, exponential backoff, and account lockout detection.
4. **Audit History & Reporting** – Stores audit sessions, recovered credentials, account statistics, and security events in a local SQLite database.

CredStrike was developed to demonstrate practical Python automation, authentication security, network programming, and responsible penetration testing methodologies.

> ⚠️ **Authorized Use Only**
>
> CredStrike performs real authentication attempts and stores recovered credentials in clear text. Use it exclusively against systems and accounts you own or have explicit written permission to test, such as local VMs, CTF environments, and synthetic lab targets. Unauthorized access attempts may be illegal. The authors accept no liability for misuse.

---

## 📑 Table of Contents

- [Features](#-features)
- [Project Architecture](#-project-architecture)
- [Technologies Used](#-technologies-used)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Usage](#-usage)
  - [1. Smart Wordlist Generator](#1-smart-wordlist-generator)
  - [2. Audit Configuration](#2-audit-configuration)
  - [3. Password Auditing](#3-password-auditing)
  - [4. Audit History](#4-audit-history)
- [How It Works](#-how-it-works)
- [Safety Model](#-safety-model)
- [Audit Database](#-audit-database)
- [Limitations](#-limitations)
- [Contributors](#-contributors)
- [License](#-license)

---

## 🚀 Features

### 1. Smart Wordlist Generator

Generate customized password wordlists using profile-based information.

**Capabilities:**
- Profile-based wordlist generation.
- Case transformations (lowercase, uppercase, capitalization, and title case).
- Word combinations (firstlast, first_last, first.last, firstLast).
- Common password suffix mutations.
- Leetspeak transformations.
- Duplicate removal and sorting.
- Configurable minimum and maximum password lengths.
- Maximum word count protection.
- Export generated wordlists to `.txt` files.

**Supported profile fields:**
- First name.
- Last name.
- Pet name.
- Birth year.
- Company name.

### 2. Multi-Protocol Authentication Testing

CredStrike supports authentication auditing across three protocols:

| Protocol | Library | Description |
|---|---|---|
| SSH | Paramiko | SSH password authentication testing |
| FTP | ftplib | FTP authentication testing |
| HTTP | Requests | HTTP login form authentication testing |

**Additional capabilities:**
- Multi-threaded authentication testing.
- Configurable worker threads.
- Connection timeout handling.
- Custom username and password wordlists.
- HTTP login field customization.
- CSRF/hidden token extraction.
- Configurable success and failure indicators.
- Independent HTTP sessions per worker.
- SSH handshake retry mechanism.
- Immediate recording of successful credentials.

### 3. Safety & Lockout Protection

A dedicated safety engine helps control authentication attempts and reduce the risk of account lockouts.

**Protection mechanisms:**
- Global request pacing across all worker threads.
- Configurable minimum and maximum delays.
- Randomized request jitter.
- Consecutive failure detection.
- Automatic cooldown periods.
- Exponential backoff.
- Account lockout indicator detection.
- Configurable failure thresholds.
- Global failure circuit breaker.
- Automatic audit termination when lockout indicators are detected.
- Automatic account abandonment after successful authentication.

### 4. Audit History & Reporting

CredStrike maintains a persistent record of authentication audit sessions.

**Capabilities:**
- SQLite-based database.
- Persistent audit session tracking.
- Recovered credential storage.
- Per-account attempt and failure statistics.
- Lockout and safety event logging.
- Interactive audit history viewer.
- Session inspection by ID.
- Exportable text reports.

---

## 🏗️ Project Architecture

CredStrike follows a modular architecture, separating each phase of the auditing process into dedicated components.

```text
CredStrike/
│
├── main.py
├── requirements.txt
├── README.md
│
├── Modules/
│   ├── CredGen.py
│   ├── CredAttack.py
│   ├── CredSafety.py
│   └── CredHistory.py
│
├── credstrike.db
├── credstrike.db-wal
├── credstrike.db-shm
│
└── credstrike_report_N.txt
```

### Module Responsibilities

| Module | Responsibility |
|---|---|
| `main.py` | Interactive CLI and module integration |
| `CredGen.py` | Smart wordlist generation |
| `CredAttack.py` | SSH, FTP, and HTTP authentication testing |
| `CredSafety.py` | Rate limiting and lockout protection |
| `CredHistory.py` | SQLite audit logging and report generation |

*Note: Database files and exported reports are generated at runtime and should not be committed to the repository.*

---

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Paramiko | SSH communication and authentication |
| Requests | HTTP communication and login testing |
| ftplib | FTP communication |
| Threading | Concurrent execution |
| SQLite3 | Persistent audit data storage |
| PyFiglet | Terminal banner and interface styling |
| Socket | Network connectivity handling |

**Python Standard Library components:** `sqlite3`, `ftplib`, `socket`, `threading`, and other built-in modules.

---

## 📋 Requirements

- Python 3.10 or higher.
- Linux or Windows.
- pip package manager.
- Git.

### Dependencies

The external dependencies are:

```text
pyfiglet
requests
paramiko
```

They are included in `requirements.txt`.

---

## 📥 Installation

**1. Clone the repository**

```bash
git clone https://github.com/Ziadhd3o/CredStrike.git
```

**2. Navigate to the project directory**

```bash
cd CredStrike
```

**3. Create a virtual environment**

```bash
python3 -m venv .venv
```

**4. Activate the virtual environment**

Linux:

```bash
source .venv/bin/activate
```

Windows:

```bash
.venv\Scripts\activate
```

**5. Install dependencies**

```bash
pip install -r requirements.txt
```

---

## ⚡ Quick Start

Launch CredStrike:

```bash
python3 main.py
```

The interactive menu provides the following options:

```text
============================================================================
||                                                                        ||
||                         CREDSTRIKE                                    ||
||                                                                        ||
||  [+] 1. Generate Smart Wordlist                                        ||
||  [+] 2. Configure Audit Settings                                       ||
||  [+] 3. Start Password Audit                                           ||
||  [+] 4. View Audit History                                             ||
||  [+] 0. Exit                                                           ||
||                                                                        ||
============================================================================
```

### Typical Lab Workflow

1. Select option `1` to generate a customized wordlist.
2. Select option `2` to configure safety settings.
3. Select option `3` to configure and start an authorized audit.
4. Select option `4` to inspect previous sessions and export reports.

---

## 📖 Usage

### 1. Smart Wordlist Generator

The generator prompts for synthetic profile information and password length constraints.

**Profile fields:**
- First name.
- Last name.
- Pet name.
- Birth year.
- Company name.

**Mutation techniques:**

| Category | Examples |
|---|---|
| Casing | lowercase, UPPERCASE, Capitalized, Title Case |
| Combinations | firstlast, first_last, first.last, firstLast |
| Suffixes | 123, 1234, !, @, 01, 99 |
| Leetspeak | a → 4, e → 3, i → 1, o → 0, s → 5, t → 7 |

**Constraints:**
- Generated entries must satisfy the selected minimum and maximum length.
- Entries are validated against an allowed character set.
- Duplicate entries are removed.
- Maximum wordlist size defaults to 50,000 entries.

**Output:**

A `.txt` file containing one password candidate per line.

Default filename:

```text
credstrike.txt
```

### 2. Configure Audit Settings

CredStrike provides configurable safety settings that control the behavior of the next audit session.

| Setting | Default | Description |
|---|---:|---|
| Minimum delay | 1.0 s | Shared interval between attempts |
| Maximum delay | 30.0 s | Maximum exponential backoff delay |
| Jitter | 0.25 s | Random additional delay |
| Backoff factor | 2.0 | Delay multiplier |
| Failure threshold | 5 | Consecutive failures before cooldown |
| Cooldown | 15.0 s | Pause duration |
| Maximum cooldowns | 0 | Maximum cooldowns per account (0 = unlimited) |
| Lockout threshold | 2 | Lockout signals before halting |
| Global failure limit | 0 | Maximum total failures (0 = unlimited) |
| Halt on lockout | True | Stop the audit on the first lockout signal |
| Abandon on success | True | Stop testing an account after valid credentials are found |

**Important:** These settings are maintained in memory and are not persisted between application runs.

### 3. Start Password Auditing

CredStrike prompts for the following configuration:

| Parameter | Description |
|---|---|
| Service | SSH, FTP, or HTTP |
| Target | Target hostname or IP address |
| Port | Service port (22, 21, or 80 by default) |
| Usernames | Comma-separated usernames or a username file |
| Wordlist | Path to a password wordlist |
| Threads | Number of worker threads (default: 4) |
| Minimum delay | Optional delay override |

**Additional HTTP configuration:**

- Login form URL.
- Username field name.
- Password field name.
- Failure indicator text.
- Success indicator text.
- CSRF/hidden token field name.
- Page URL containing the CSRF token.

#### SSH Authentication Handling

SSH authentication uses Paramiko.

- Each attempt creates a fresh SSH client connection.
- SSH key authentication and agent authentication are disabled.
- Connection and handshake errors are retried.
- Default connection retries: 2.
- Default retry delay: 1 second.
- Five consecutive connection errors cause the target to be classified as unreachable.
- Network connectivity errors are not counted as incorrect password attempts.

This distinction prevents connection problems from incorrectly triggering the authentication failure and cooldown mechanisms.

### 4. View Audit History

The history viewer allows users to inspect the last 20 audit sessions.

Each session contains information such as:

- Session ID and start time.
- Target and service.
- Audit status.
- Total attempts.
- Successful credentials.
- Recovered username/password pairs.
- Per-account statistics.
- Safety events.
- Audit termination reason.

Sessions can also be exported as text reports.

Default report naming:

```text
credstrike_report_<session_id>.txt
```

---

## ⚙️ How It Works

CredStrike organizes the password auditing process into four connected phases.

```text
                  ┌──────────────────────┐
                  │       main.py        │
                  │    Main CLI Menu    │
                  └──────────┬───────────┘
                             │
           ┌─────────────────┼─────────────────┐
           │                 │                 │
           ▼                 ▼                 ▼
   ┌──────────────┐  ┌──────────────┐  ┌──────────────┐
   │   CredGen    │  │  CredSafety  │  │  CredHistory │
   │              │  │              │  │              │
   │ Wordlist     │  │ Rate Limiting│  │ SQLite Audit │
   │ Generation   │  │ Lockout      │  │ Logs &       │
   │ & Mutations  │  │ Protection   │  │ Reports      │
   └──────┬───────┘  └──────┬───────┘  └──────▲───────┘
          │                 │                 │
          ▼                 ▼                 │
   ┌──────────────────────────────────┐      │
   │           CredAttack             │      │
   │                                  │      │
   │       Multi-threaded Testing     │      │
   │                                  │      │
   │       SSH / FTP / HTTP           │      │
   └────────────────┬─────────────────┘      │
                    │                        │
                    ▼                        │
              Target Service ────────────────┘
```

### Authentication Workflow

1. `CredGen.py` generates a customized password wordlist.
2. `CredSafety.py` provides the safety configuration.
3. `CredAttack.py` queues username/password combinations.
4. Worker threads execute service-specific authentication tests.
5. The safety engine controls request pacing before and after attempts.
6. Successful credentials are immediately recorded in SQLite.
7. `CredHistory.py` provides session inspection and report export.

---

## 🛡️ Safety Model

Safety is a central part of CredStrike's architecture.

Repeated authentication failures can trigger account lockouts, IP bans, or service-side rate limits.

CredStrike implements several mechanisms to reduce these risks:

**Global Pacing**

A shared timer controls the interval between attempts across all worker threads. Increasing the number of threads does not bypass the global minimum delay.

**Jitter**

Adds randomized delays between attempts to avoid perfectly uniform request timing.

**Cooldowns & Exponential Backoff**

After a configured number of consecutive failures, the audit pauses. Subsequent delays can increase according to the configured backoff factor.

**Lockout Detection**

The tool monitors responses for indicators such as:

- Too many authentication failures.
- Account locked.
- Rate limit.
- Temporarily blocked.
- CAPTCHA.
- Banned.

When lockout indicators are detected, the account is abandoned and the audit can be halted.

**Circuit Breaker**

An optional global failure limit can stop the entire audit after a configured number of failures.

**Abandon on Success**

Once valid credentials are identified, the account is no longer tested.

> These controls reduce risk but cannot guarantee that an account lockout or IP ban will not occur. Always test within an authorized environment.

---

## 🗄️ Audit Database

CredStrike uses SQLite to maintain persistent audit records.

By default, the database is created next to `main.py`.

You can specify a different database location using:

Linux:

```bash
export CREDSTRIKE_DB=/path/to/other.db
```

Windows:

```cmd
set CREDSTRIKE_DB=C:\path\to\other.db
```

### Database Structure

| Table | Contents |
|---|---|
| `sessions` | Audit targets, services, configurations, status, counts, and elapsed time |
| `credentials` | Recovered username/password pairs, targets, and capture timestamps |
| `account_stats` | Per-account attempts, failures, successes, lockout, and abandonment status |
| `events` | Cooldowns, lockout signals, audit halts, and successful authentication events |

**Database Security:**

- SQLite WAL mode is enabled.
- Database files are created with `0600` permissions on POSIX systems.
- WAL and shared-memory sidecar files are also restricted.
- Successful credentials are recorded immediately to reduce data loss if the application crashes.

⚠️ **Sensitive Data Warning**

The database stores recovered passwords in clear text by design.

Protect the database, avoid shared drives, never commit it to a public repository, and delete it when it is no longer needed.

---

## ⚠️ Limitations

Current implementation limitations include:

- SSH password authentication only; key-based authentication and keyboard-interactive flows are not tested.
- HTTP support assumes a simple form POST.
- JavaScript-rendered authentication flows are out of scope.
- Multi-step SSO authentication is not supported.
- CAPTCHA-protected pages are out of scope.
- No proxy support.
- FTP uses clear-text USER/PASS and does not support FTPS.
- Safety configuration changes are not persisted between runs.
- Wordlist generation supports a single profile at a time.
- Existing breach corpora are not consumed.
- Audit databases and exported reports contain sensitive credentials in clear text.

---

## 👥 Contributors

CredStrike is developed through collaboration and practical exploration of cybersecurity, Python automation, and authentication security.

| Contributor | Role | GitHub |
|---|---|---|
| **Ziad Hodeeb** | Project Author | [@Ziadhd3o](https://github.com/Ziadhd3o) |
| **Ibrahim Nafea** | Contributor | [@nimbost](https://github.com/nimbost) |
| **Mazen Mohamed** | Contributor | [@KoNiX-EGY](https://github.com/KoNiX-EGY) |

We appreciate the contributions and collaboration that helped bring CredStrike together.

---

## 📜 License

No license has been specified yet.

Until a license is added to the repository, all rights are reserved by the copyright holders.

---

## 🎯 Project Goals

CredStrike was developed to explore and demonstrate:

- Password security and authentication mechanisms.
- Python automation for security testing.
- Multi-threaded network programming.
- SSH, FTP, and HTTP authentication workflows.
- Rate limiting and account lockout protection.
- Secure audit logging and reporting.
- Modular software architecture.
- Practical penetration testing concepts.

---

<p align="center">
  <b>CredStrike — Understand. Audit. Secure.</b>
  <br>
  <sub>Built for learning, designed for responsible security testing.</sub>
</p>
