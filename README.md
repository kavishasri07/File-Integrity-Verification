# Integrix

**Detect. Verify. Secure.**

Integrix checks file integrity with SHA-256 baselines, records verification history, documents file changes, and exports CSV or TXT reports.

**Hosted site:** [integrix-system.vercel.app](https://integrix-system.vercel.app)
**GitHub:** [kavishasri07/File-Integrity-Verification](https://github.com/kavishasri07/File-Integrity-Verification)

## Choose how to use Integrix

### Run locally to monitor files on your computer

The local Flask app can read files and folders available to the computer running it. It stores its data in `database/integrity.db` using SQLite.

Requirements: Python 3.11 or newer.

1. Open PowerShell in the project directory.
2. Create and activate a virtual environment:

   ```powershell
   python -m venv venv
   venv\Scripts\activate
   ```

3. Install dependencies and start the app:

   ```powershell
   pip install -r requirements.txt
   python app.py
   ```

4. Open [http://127.0.0.1:5000](http://127.0.0.1:5000), create an account, and sign in.
5. Add a file or folder under **Monitored Files**, create a baseline, then run **Verify Integrity**.

The local app binds to `127.0.0.1`. On first start, it initializes the SQLite database automatically. Passwords are stored as one-way hashes.

### Use the hosted site

The hosted Flask app uses a free Neon PostgreSQL database connected through Vercel. Account details and monitoring records—such as target paths, baseline hashes, change notes, and verification history—are stored in that database. File contents are not stored there.

Vercel SSO protection is currently enabled, so visitors must have access to the Vercel team before they can reach Integrix’s own login page. The hosted app cannot read files on your personal computer. Use the local app for ongoing monitoring of files on your computer.

## Check one file

**Quick File Check** calculates a SHA-256 digest for a selected file and can compare it with an optional trusted digest. On the hosted site, the browser calculates the hash locally: file contents are not uploaded, and the result is not saved to your account. The browser check supports files up to 100 MB. The local app can also perform this one-time check.

A SHA-256 comparison checks whether bytes match. It is not a malware scan and does not determine whether a change was malicious.

## Monitoring workflow

1. Add a file or folder as a monitoring target.
2. Create a baseline to save its current SHA-256 digests.
3. Verify integrity later to compare current files with the baseline.
4. Document expected or unexpected changes with a reason.
5. Review **Verification History** and export reports from **Reports**.

Folder scans recurse and skip symbolic links. Files are read in 8,192-byte chunks. Baselines are preserved snapshots; replacing the active baseline does not remove earlier verification records. Removing a target removes only the monitoring selection.

Possible verification results include `INTACT`, `MODIFIED`, `DELETED`, and `NEW`. A mismatch means contents differ from the baseline; it does not establish malicious intent.

## Project modules

- `app.py`: Flask routes, authentication, and application actions
- `hashing.py`: chunked SHA-256 implementation
- `file_monitor.py`: target validation and safe recursive scanning
- `integrity_checker.py`: baseline snapshots and verification results
- `database.py`: SQLite for local use and PostgreSQL for hosted use
- `report_generator.py`: CSV and TXT exports
- `templates/`, `static/`: Jinja pages, styles, and browser-side interactions

## Development checks

Run the local test suite from the project root:

```powershell
python -m unittest -v test_system
```

The tests use a temporary SQLite database and temporary files. Symlink checks are skipped on Windows accounts that cannot create symbolic links.
## Security

- Passwords are stored as one-way hashes. New hosted accounts require a password of at least 12 characters.
- State-changing forms use CSRF tokens. Login and signup attempts are rate limited, and login errors do not reveal whether an email exists.
- Session cookies are HTTP-only, use SameSite=Lax, and use Secure over HTTPS. Sessions expire after 8 hours.
- Monitoring records are isolated by account. The hosted database stores account and integrity metadata, not file contents.
- The app sends restrictive browser security headers and protects CSV exports from spreadsheet formula injection.
- Local use creates a random secret key outside the project folder. Hosted use requires `SECRET_KEY` to be configured in Vercel.
- Vercel SSO protection is enabled for the hosted deployment.
## Troubleshooting

- **`python` is not recognized:** install Python 3.11+ and enable the Python PATH option, then reopen PowerShell.
- **PowerShell blocks activation:** run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in the current session, then activate `venv\Scripts\activate`.
- **Flask is missing:** activate the virtual environment and run `pip install -r requirements.txt`.
- **Port 5000 is occupied:** close the other service using that port, or change the port in the final `app.run()` line in `app.py`.
- **A file is not detected:** ensure it is within an active monitoring target and run verification again.
- **Access is denied:** choose files your Windows account can read.
