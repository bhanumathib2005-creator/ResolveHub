# ResolveHub – Online Complaint and Grievance Portal

A full-stack grievance management web application built with **Python Flask**, **SQLite**, and a responsive **HTML, CSS, and JavaScript** SaaS UI.

## Features Implemented

- **Authentication & Sessions:** User registration, Werkzeug password hashing (`generate_password_hash` / `check_password_hash`), login, logout, and HTTP-only session cookies.
- **Role-Based Access Control (RBAC):** Separate `user` and `admin` roles; protected `@admin_required` routes return `403 Forbidden` for non-admin users, and regular users can only view their own complaints.
- **Persistent SQLite Storage:** `users` and `complaints` tables stored in `instance/resolvehub.db` across server restarts.
- **Complaint Lifecycle:** Unique Complaint IDs (`RH-2026-XXXXXX`), three statuses (`Pending`, `In Progress`, `Resolved`), team/admin assignment, and official admin responses.

## Default Admin Credentials

Seeded automatically on first startup in `database.py` (when no admin exists):
- **Email:** `admin@resolvehub.edu`
- **Password:** `Admin@123`

## Routes Overview

- `/` — Landing page with live SQLite overview
- `/register` — User registration (`role='user'`)
- `/login` & `/logout` — Session authentication
- `/dashboard` — Logged-in user's complaints and filters (`@login_required`)
- `/submit` — Submit a new complaint (`@login_required`)
- `/track` — Look up a complaint by Complaint ID (`@login_required`)
- `/complaints/<tracking_code>` — Complaint detail & ownership check (`@login_required`)
- `/admin` — Admin console viewing all complaints (`@admin_required`)
- `/admin/complaints/<tracking_code>/update` — Admin status, assignment & response update (`@admin_required`)
- `/api/health` — JSON health check verifying Flask & SQLite connectivity

## Running the App

```powershell
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Visit `http://127.0.0.1:5000` in your browser.
