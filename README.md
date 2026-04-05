# Auth Log Analyzer

This intermediate cybersecurity project analyzes Linux authentication logs to find brute-force attempts, suspicious successful logins, and unusual login times.

## Why this is a cybersecurity project

Authentication logs are a core source for threat hunting and incident response. Reviewing repeated failures, successful logins after failures, and off-hours access helps identify real attacker behavior.

## Project Structure

```text
cybersec/
└── mid/
    └── auth_log_analyzer/
        ├── auth_log_analyzer.py
        └── README.md
```

## How to run

Analyze an auth log:

```bash
cd /home/whitedevil/cybersec/mid/auth_log_analyzer
python3 auth_log_analyzer.py /var/log/auth.log
```

Tune thresholds:

```bash
python3 auth_log_analyzer.py /var/log/auth.log --failure-threshold 5 --offhours-start 22 --offhours-end 6
```

## What it detects

- repeated failed SSH logins by IP
- successful SSH logins after previous failures
- logins outside normal business hours

## Skill level

Mid level
