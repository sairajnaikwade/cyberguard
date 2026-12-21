# CyberGuard — Network Vulnerability Scanner

An asynchronous, full-stack network vulnerability scanner and threat intelligence platform built with Python, Flask, Celery, and Nmap.

![Python Version](https://img.shields.io/badge/Python-3.12%20%7C%203.13-blue?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.0-green?style=for-the-badge&logo=flask)
![Celery](https://img.shields.io/badge/Celery-5.3-green?style=for-the-badge&logo=celery)
![CI Build](https://github.com/sairajnaikwade/cyberguard/actions/workflows/ci.yml/badge.svg?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)

---

[Setup](#installation--setup) · [Docker](#docker-deployment) · [Test runs](https://github.com/sairajnaikwade/cyberguard/actions/workflows/ci.yml) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

> **Upgrading?** Set a fresh `SECRET_KEY` before restarting. Previous default keys are rejected. Compose now publishes the dashboard on localhost only. See the [upgrade notes](SECURITY.md#upgrading-from-an-older-configuration).

## ⚠ Legal Disclaimer

**Only scan systems you own or have explicit written permission to test.**  
Unauthorized port scanning and vulnerability testing may violate local and international cybersecurity laws (such as the Computer Misuse Act or CFAA).

---

## Features

* **Asynchronous Scanning**: Wraps system-level Nmap binaries inside Celery background workers to scan ports, services, and run vulnerability scripts without blocking Flask threads.
* **CVE Enrichment**: Correlates identified services with live vulnerability data using the NIST NVD API (with fallback support across CVSS v3.1, v3.0, and v2).
* **Caching Layer**: Local SQLite caching of CVE requests (`NvdCache`) to prevent redundant API queries and respect external rate limits.
* **Threat Intelligence**: Performs Shodan lookup queries on public target IPs to gather ASN, ISP, location metadata, and open-port configurations.
* **Scheduled Scans**: Recurring scans (e.g., daily, weekly intervals) managed through background APScheduler cron instances.
* **Alerting**: Dispatches automated SMTP email alerts when critical severity vulnerabilities (CVSS >= 9.0) are found.
* **Security Controls**: Features route-specific rate limits (Flask-Limiter) for login (10/min), registration (5/hr), and scanning (20/hr), scrypt password hashing, and secure session management.
* **Reporting**: Exports detailed scan results to high-contrast PDF reports via ReportLab and tabular spreadsheet outputs via CSV.

---

## System Architecture

```mermaid
graph TD
    Browser[User Browser / Frontend] -->|HTTP Requests| Flask[Flask Web App]
    Flask -->|Create Scan| DB[(SQLite Database)]
    Flask -->|Queue Task| Redis{Redis Message Broker}
    Redis -->|Dispatch Task| Worker[Celery Worker]
    Worker -->|Execute Scan| Nmap[Nmap Scanner Engine]
    Nmap -->|Retrieve Port Details| Worker
    Worker -->|Keyword Search| NVD[NIST NVD API]
    Worker -->|Threat Intel IP Query| Shodan[Shodan API]
    NVD -.->|Cache Result| DB
    Worker -->|Save Scan Details & Risk Score| DB
    Worker -->|Critical CVE Detected| SMTP[SMTP Server]
    SMTP -->|Email Alert| User[User Email Box]
    Browser -->|Polled Status Query| Flask
    Flask -->|Read Status| DB
    Browser -->|Export Action| Reports[ReportLab PDF / CSV Exporter]
    Reports -->|Read Details| DB
    Reports -->|Downloadable File| Browser
```

---

## Screenshots & Demonstration


* **Dashboard (Desktop View)**:
  ![Dashboard Desktop](docs/screenshots/dashboard.png)

* **Authentication (Login View)**:
  ![Login Portal](docs/screenshots/login.png)

---


## Installation & Setup

### Prerequisites
- Python 3.12+
- Nmap scanner binary installed and configured in your system's PATH.
- Redis server running locally or accessible via network.

### Steps

1. **Clone the Repository**
   ```bash
   git clone https://github.com/sairajnaikwade/cyberguard.git
   cd cyberguard
   ```

2. **Set a private session key**

   Generate a key once per installation.

   ```sh
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

   Save the output privately. For local development set the same value in each terminal before starting Flask, migrations or workers. In Bash use `export SECRET_KEY='your-generated-value'`. In PowerShell use `$env:SECRET_KEY = 'your-generated-value'`. Replace the example text. Do not commit the key. See [.env.example](.env.example) for optional settings. Local processes read environment variables directly.

3. **Install Dependencies**
   It is recommended to run the app inside a virtual environment:
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```

4. **Initialize the Database**
   Apply migrations to generate the baseline database structure:
   ```bash
   flask db upgrade
   ```

5. **Start the Background Workers & Server**
   Start the Redis broker (if running locally). Then run the Celery worker and the Flask application in separate terminal windows:
   
   **Run Celery worker:**
   ```bash
   celery -A celery_worker.celery_app worker --loglevel=info
   ```
   
   **Run Flask web application:**
   ```bash
   flask run
   ```

---

## Docker Deployment

Copy `.env.example` to `.env` if you do not already have one. Set `SECRET_KEY` to the generated value. Compose reads it from the shell or the local file. Validate without printing resolved secrets.

```sh
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

Open http://127.0.0.1:5000 on the host. This configuration is for local development. Stop with `docker compose down`. The local `instance/` directory persists across restarts.

## Test Suite & Quality Gates

The project contains a comprehensive test suite covering routing, database models, background scheduler queues, report formatting, and mock external API responses.

### Running Tests Locally
To execute the pytest suite with code coverage:
```bash
pytest --cov=. --cov-report=term-missing tests/
```

### Verify session configuration

Run these isolated tests from the repository root with Python alone.

```sh
python -m unittest discover -s tests -p test_session_config.py -v
```

For full results, open [CyberGuard CI](https://github.com/sairajnaikwade/cyberguard/actions/workflows/ci.yml) and select the run matching your commit. Successful runs publish a `coverage-report` artifact.

## License

MIT — free to use, modify, and distribute.
