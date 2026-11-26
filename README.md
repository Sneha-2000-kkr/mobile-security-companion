# Mobile Security Companion

PWA + FastAPI scanner + Telegram bot for personal phone safety (link/QR scan, password leak check with
k-anonymity, hygiene checklist, unified alert feed).

* **Start here:** [`MOBILE_PWA_BOOK_OF_WORK.md`](MOBILE_PWA_BOOK_OF_WORK.md) — overview, design trade-offs, tests, install guide.
* Quick start: `pip install -r requirements-dev.txt && pytest`, then
  `cd backend && DEV_MODE=1 SCAN_ONLINE=0 uvicorn app.main:app --reload` and open <http://localhost:8000>.
* Secrets go in `.env` (see `.env.example`). Never commit it.
