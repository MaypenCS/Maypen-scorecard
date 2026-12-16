# Updating Maypen Scorecard at scorecard.maypencs.net

This is the runbook for updating the live Scorecard on the IONOS VPS (Debian 13): back up, pull,
restart, check, and roll back if anything looks wrong. The first install is in the README under
[Deploying (Linux + Cloudflare)](../README.md#deploying-linux--cloudflare).

Paths and names below come from this repo's own files (`deploy/scorecard.service` and the README's
deploy steps). Anything that can only be checked on the VPS itself is marked
**Romaine to confirm**.

```
visitor → Cloudflare (HTTPS) → tunnel (cloudflared on the VPS) → 127.0.0.1:8090 → uvicorn → app.main:app
```

Commands run on the VPS as your normal user with `sudo`.

---

## 0. Where it lives

| What | Where | Source |
|---|---|---|
| Code (git checkout of `MaypenCS/Maypen-scorecard`, branch `main`) | `/opt/maypen-scorecard` | `deploy/scorecard.service` `WorkingDirectory`, README |
| Python venv | `/opt/maypen-scorecard/.venv` | `deploy/scorecard.service` `ExecStart` |
| systemd service | `scorecard` (unit file `/etc/systemd/system/scorecard.service`, a copy of `deploy/scorecard.service`) | README |
| Runs as | system user `scorecard` | `deploy/scorecard.service` `User=` |
| Listens on | `127.0.0.1:8090` (never a public port) | `deploy/scorecard.service` `ExecStart` |
| Settings | `/opt/maypen-scorecard/.env` (holds `SCORECARD_SALT` and other secrets: never print or copy it) | `deploy/scorecard.service` `EnvironmentFile=` |
| Data (SQLite) | `/opt/maypen-scorecard/data/scorecard.db`, the only folder the service may write | README `.env` line, `ReadWritePaths=` |
| Backups | `/var/backups/maypen-scorecard/` (created by `scripts/backup.sh`) | `scripts/backup.sh` |
| Optional PQC status job | `pqc-status.service` + `pqc-status.timer`, output in `data/pqc` | README, "PQC status job" |

**Romaine to confirm** (once, then delete this list):

1. The database path. This prints only that one line of `.env`, nothing secret:
   `sudo grep '^SCORECARD_DB=' /opt/maypen-scorecard/.env`.
   Expected: `SCORECARD_DB=/opt/maypen-scorecard/data/scorecard.db`. If it's different, pass that
   path to `scripts/backup.sh` in every step below.
2. `/opt/maypen-scorecard` is a git checkout on `main` that can pull from GitHub. The repo is
   **private**, so the VPS needs read access (a read-only deploy key or a signed-in `gh`).
   `sudo git -C /opt/maypen-scorecard remote -v` and `sudo git -C /opt/maypen-scorecard fetch`
   should both work without asking for a password. If `fetch` asks for a username or password,
   stop: don't type a token into the prompt.
3. The installed unit still matches the repo's copy:
   `systemctl cat scorecard` should show the same `User`, `WorkingDirectory`, `EnvironmentFile`
   and `ExecStart` as `deploy/scorecard.service`.
4. The tunnel's public hostname `scorecard.maypencs.net` points at `http://127.0.0.1:8090`
   (Cloudflare Zero Trust → Networks → Tunnels).

## 1. Back up the database

```bash
cd /opt/maypen-scorecard
sudo bash scripts/backup.sh
# prints e.g. /var/backups/maypen-scorecard/scorecard_2026-12-06_221500Z.db
```

`scripts/backup.sh` uses SQLite's online backup, so the app can stay running. It uses the `sqlite3`
command if it's installed (`sudo apt install sqlite3`), otherwise Python's built-in `sqlite3`
module, then runs an integrity check on the copy. The path of the copy is the only thing it prints
to stdout. A non-zero exit means **no usable backup was made: stop here.** The folder and file are
owner-only (root) because they hold scan history and salted IP hashes.

Options: `sudo bash scripts/backup.sh [DB_PATH] [BACKUP_DIR]`, or the `SCORECARD_DB` /
`SCORECARD_BACKUP_DIR` environment variables.

**First time only:** a VPS still on v0.2.0 has no `scripts/backup.sh` yet. Run GitHub's copy
without changing the checkout:

```bash
cd /opt/maypen-scorecard
sudo git fetch origin
sudo git show origin/main:scripts/backup.sh | sudo bash -s
```

## 2. Update

```bash
cd /opt/maypen-scorecard
sudo git status --short                       # must print nothing; if not, stop and ask Romaine
sudo git rev-parse HEAD | sudo tee /var/backups/maypen-scorecard/previous-commit
sudo .venv/bin/pip freeze | sudo tee /var/backups/maypen-scorecard/previous-packages.txt
sudo git pull --ff-only origin main
sudo .venv/bin/pip install -r requirements.txt
sudo systemctl restart scorecard
```

`--ff-only` refuses to merge if the VPS copy has drifted from `main`. If it refuses, stop and ask
Romaine. The unit file hasn't changed since v0.1.0. If a future release changes
`deploy/scorecard.service`, also run
`sudo cp deploy/scorecard.service /etc/systemd/system/ && sudo systemctl daemon-reload` before
the restart.

## 3. Health check

```bash
systemctl is-active scorecard                           # active
curl -fsS http://127.0.0.1:8090/api/health; echo        # {"ok":true,"version":"0.3.0"}
curl -fsS https://scorecard.maypencs.net/api/health; echo
journalctl -u scorecard -n 50 --no-pager                # no tracebacks since the restart
```

The `version` must match `scorecard/__init__.py` on `main`. Then open https://scorecard.maypencs.net
and scan `maypencs.net`. In v0.3.0 the Website & TLS section lists **Post-quantum key exchange** as
an INFO row (weight 0, it doesn't change the grade), and the PDF report shows it too.

If any check fails, go to step 4.

## 4. Roll back to the previous commit

```bash
cd /opt/maypen-scorecard
PREV=$(sudo cat /var/backups/maypen-scorecard/previous-commit)
sudo git checkout --detach "$PREV"
sudo .venv/bin/pip install -r /var/backups/maypen-scorecard/previous-packages.txt
sudo systemctl restart scorecard
curl -fsS http://127.0.0.1:8090/api/health; echo        # shows the previous version
```

This leaves the checkout on a detached commit. The next update starts with
`sudo git checkout main` before step 2.

**The database normally doesn't need restoring.** v0.3.0 doesn't change the schema (`app/store.py`
is unchanged since v0.2.0 and creates its tables with `CREATE TABLE IF NOT EXISTS`), so rolling
back from v0.3.0 to v0.2.0 leaves the data as it is. Restore a backup only if the
data itself is damaged, and ask Romaine first, because it discards scans made since the backup:

```bash
sudo systemctl stop scorecard
sudo cp /var/backups/maypen-scorecard/scorecard_<timestamp>.db /opt/maypen-scorecard/data/scorecard.db
sudo chown scorecard /opt/maypen-scorecard/data/scorecard.db
sudo chmod 600 /opt/maypen-scorecard/data/scorecard.db
sudo systemctl start scorecard
```

## Good to know

- **Package versions are pinned.** `constraints.txt` holds the exact versions CI tested, and
  `requirements.txt` points to it, so the normal install command also applies package updates.
  `previous-packages.txt` records what was installed before the update, so a rollback restores those
  versions too. The weekly `dependency-audit` workflow goes red if a pinned version has a known
  vulnerability.
- **Backups pile up.** The script never deletes anything. List them with
  `sudo ls -lh /var/backups/maypen-scorecard` and remove old ones by hand when they're no longer
  needed. **Romaine to confirm:** whether to keep a fixed number, and whether a copy should also
  leave the VPS.
- **The PQC status job is a separate step.** Updating to v0.3.0 doesn't install
  `pqc-status.timer` or set `SCORECARD_PQC_TOKEN`. That's the README's "Install on the VPS
  (Romaine)" section, and `/api/pqc` returns 404 until it's done.
- **Never touch `.env` during an update.** `SCORECARD_SALT` in it is the secret behind the salted
  IP hashes that the per-IP rate limit counts. Changing it resets every visitor's scan count.
- **Tests before deploying:** `python -m pytest -q` on any checkout runs fully offline. CI runs
  them on every push (`.github/workflows/tests.yml`).
