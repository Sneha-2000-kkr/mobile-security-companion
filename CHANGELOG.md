# Changelog

All notable changes to Aegis Mobile Security Companion are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- CI on GitHub Actions: unit/API tests and Playwright PWA browser tests as separate jobs.

### Fixed
- Domain-age tests used a hard-coded "today", so they started failing a week after they were written.
- Static PWA test now expects the current "Aegis" product name.

## [1.0.0]

Baseline imported into version control: installable PWA, FastAPI link/QR/message scanner with explainable
risk scoring, k-anonymity password breach check, device posture checklist, unified alert feed, Telegram bot.
