# Warden

**An open-source laptop monitoring and curfew management system built with Python and FastAPI.**

Warden is a lightweight monitoring and management system designed for hostels, dormitories, study halls, computer labs, and other supervised environments.

It combines device heartbeats, activity monitoring, configurable schedules, alerts, role-based access, and an administrative dashboard.

<sub>**Status: Work in Progress** — Warden is functional, but development is ongoing. Features, architecture, and deployment instructions may change.</sub>

## Overview

Warden consists of three main components:

- **Backend:** A FastAPI server responsible for authentication, device registration, monitoring data, schedules, alerts, and audit records.
- **Windows Agent:** A lightweight Python agent that communicates with the backend and reports device activity.
- **Dashboard and Launcher:** A web-based administrative dashboard and a Windows setup launcher for device registration and role selection.

## Features

The current project includes:

- **Device Heartbeats:** Periodic device check-ins and detection of missing heartbeats.
- **Activity Monitoring:** Reports active application and window information from enrolled devices.
- **Alert System:** Flags configured activity and device-status events.
- **Schedule Management:** Prayer-time calculations and configurable schedules.
- **Role-Based Access:** Separate administrative and council permissions.
- **Device Registration:** Student/device claiming and registration workflows.
- **Temporary PINs:** Single-use, expiring PINs for authorized extensions.
- **Audit Logging:** Records important administrative and system events.
- **CSV Support:** Import device rosters into the backend.
- **Windows Launcher:** A desktop setup application packaged using PyInstaller.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Database | SQLite |
| API validation | Pydantic |
| Dashboard | HTML, CSS, JavaScript |
| Windows agent | Python |
| Desktop packaging | PyInstaller |
| Deployment configuration | Render Blueprint |

## Architecture

```text
                 Warden Dashboard
                        |
                        v
                  FastAPI Backend
                        |
                 SQLite Database
                        |
              ---------------------
              |                   |
              v                   v
        Windows Agent       Management API
              |
              v
       Device Heartbeats
       Activity Information
       Power Events
```

## Project Structure

| File | Purpose |
|---|---|
| `warden_backend.py` | Backend API, database operations, monitoring and scheduling |
| `warden_agent.py` | Windows monitoring and heartbeat agent |
| `warden_setup_launcher.py` | Windows first-launch setup application |
| `alhadi_dashboard_v5.html` | Web-based management dashboard |
| `requirements.txt` | Backend dependencies |
| `render.yaml` | Render deployment configuration |
| `Warden.spec` | PyInstaller build configuration |

## Getting Started

Warden is under active development. The following describes the intended development setup.

### Backend

1. Install Python.
2. Clone the repository.
3. Install the dependencies:

```bash
pip install -r requirements.txt
```

4. Configure the required environment variables and database settings.
5. Start the FastAPI server using the project's configured entry point.

### Windows Agent and Launcher

The Windows agent and launcher are separate components. Their setup and packaging requirements are documented in the source files and may evolve during development.

## Privacy and Security

Warden handles potentially sensitive device activity information.

Important considerations:

- Never commit real student names, personal information, credentials, or database files to a public repository.
- Use private roster imports for real deployments.
- Configure unique passwords and setup codes.
- Restrict access to administrative functions and monitoring records.
- Inform users about monitoring and establish appropriate consent and data-retention policies.
- Do not assume monitoring software is tamper-proof, particularly on devices where users have administrator privileges.

**Warden is not currently presented as a production-ready security or surveillance solution.**

## Roadmap

Planned areas of continued development include:

- [ ] Discord webhook notifications
- [ ] On-demand screen snapshots
- [ ] Further curfew enforcement functionality
- [ ] Persistent cloud database support
- [ ] ChromeOS extension
- [ ] Improved deployment and configuration workflows
- [ ] Additional security, privacy, and reliability improvements

## License

MIT License. See [LICENSE](LICENSE).

---

**Built as an independent open-source software project.**
