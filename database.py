"""SQLite database setup, authentication helpers, and complaint queries for ResolveHub."""

import os
import secrets
import sqlite3
import string
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "resolvehub.db")

ALLOWED_CATEGORIES = [
    "Academic",
    "Hostel & Mess",
    "IT & Wi-Fi",
    "Infrastructure",
    "Transport",
    "Administration",
    "Other",
]

ALLOWED_PRIORITIES = ["Low", "Medium", "High"]

ALLOWED_STATUSES = ["Pending", "In Progress", "Resolved"]

DEFAULT_ASSIGNEE_TEAMS = [
    "IT & Network Desk",
    "Hostel & Mess Office",
    "Campus Maintenance",
    "Academic Affairs",
    "Transport Desk",
    "Student Welfare",
]


def get_db_connection():
    """Create and return a SQLite connection with dict-like row access."""
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """Create Users and Complaints tables, migrate legacy columns, and seed default admin."""
    conn = get_db_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS complaints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tracking_code TEXT NOT NULL UNIQUE,
                user_id INTEGER,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                location TEXT NOT NULL DEFAULT '',
                priority TEXT NOT NULL DEFAULT 'Medium',
                description TEXT NOT NULL,
                reporter_name TEXT NOT NULL DEFAULT '',
                reporter_email TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Pending',
                assigned_admin_id INTEGER,
                assigned_to TEXT NOT NULL DEFAULT 'Unassigned',
                admin_response TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (assigned_admin_id) REFERENCES users (id) ON DELETE SET NULL
            )
            """
        )

        # Safe migrations for any database created in earlier setup steps
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(complaints)").fetchall()
        }
        if "user_id" not in existing_cols:
            conn.execute(
                "ALTER TABLE complaints ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE CASCADE"
            )
        if "priority" not in existing_cols:
            conn.execute(
                "ALTER TABLE complaints ADD COLUMN priority TEXT NOT NULL DEFAULT 'Medium'"
            )
        if "location" not in existing_cols:
            conn.execute(
                "ALTER TABLE complaints ADD COLUMN location TEXT NOT NULL DEFAULT ''"
            )
        if "assigned_admin_id" not in existing_cols:
            conn.execute(
                "ALTER TABLE complaints ADD COLUMN assigned_admin_id INTEGER REFERENCES users(id) ON DELETE SET NULL"
            )
        if "assigned_to" not in existing_cols:
            conn.execute(
                "ALTER TABLE complaints ADD COLUMN assigned_to TEXT NOT NULL DEFAULT 'Unassigned'"
            )
        if "admin_response" not in existing_cols:
            conn.execute(
                "ALTER TABLE complaints ADD COLUMN admin_response TEXT NOT NULL DEFAULT ''"
            )
            if "resolution_note" in existing_cols:
                conn.execute(
                    "UPDATE complaints SET admin_response = resolution_note WHERE admin_response = ''"
                )

        # Normalize any older status labels to the canonical 3 statuses
        conn.execute(
            "UPDATE complaints SET status = 'Pending' WHERE status NOT IN ('Pending', 'In Progress', 'Resolved')"
        )

        # Seed default administrator accounts if they do not exist yet
        default_admins = [
            ("Portal Administrator", "admin@resolvehub.edu"),
            ("IT & Network Admin", "it.admin@resolvehub.edu"),
            ("Facilities Admin", "facilities.admin@resolvehub.edu"),
        ]
        for admin_name, admin_email in default_admins:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE LOWER(email) = LOWER(?)",
                (admin_email,),
            ).fetchone()
            if not exists:
                conn.execute(
                    """
                    INSERT INTO users (full_name, email, password_hash, role)
                    VALUES (?, ?, ?, 'admin')
                    """,
                    (admin_name, admin_email, generate_password_hash("Admin@123")),
                )

        conn.commit()
    finally:
        conn.close()


# ==========================================================================
# User Queries & Authentication Helpers
# ==========================================================================

def create_user(full_name, email, password):
    """Register a new standard user with a securely hashed password."""
    normalized_email = email.strip().lower()
    password_hash = generate_password_hash(password)
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role)
            VALUES (?, ?, ?, 'user')
            """,
            (full_name.strip(), normalized_email, password_hash),
        )
        conn.commit()
        return get_user_by_id(cursor.lastrowid)
    finally:
        conn.close()


def get_user_by_email(email):
    """Look up a user record by email (case-insensitive)."""
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(?)",
            (email.strip(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(user_id):
    """Look up a user record by primary key ID."""
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, full_name, email, role, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def authenticate_user(email, password):
    """Verify email and password against stored hash; return user dict or None."""
    user = get_user_by_email(email)
    if user and check_password_hash(user["password_hash"], password):
        return {
            "id": user["id"],
            "full_name": user["full_name"],
            "email": user["email"],
            "role": user["role"],
            "created_at": user["created_at"],
        }
    return None


def get_admin_users():
    """Return all administrator accounts from SQLite for complaint assignment."""
    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT id, full_name, email FROM users WHERE role = 'admin' ORDER BY full_name ASC"
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_admin_by_id(admin_id):
    """Return an administrator user by ID, or None if not found/not an admin."""
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, full_name, email FROM users WHERE id = ? AND role = 'admin'",
            (admin_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


# ==========================================================================
# Complaint Queries
# ==========================================================================

def generate_tracking_code(conn):
    """Generate a unique human-friendly complaint ID such as RH-2026-A4K9X2."""
    alphabet = string.ascii_uppercase + string.digits
    while True:
        suffix = "".join(secrets.choice(alphabet) for _ in range(6))
        code = f"RH-2026-{suffix}"
        exists = conn.execute(
            "SELECT 1 FROM complaints WHERE tracking_code = ?", (code,)
        ).fetchone()
        if not exists:
            return code


def create_complaint(user_id, reporter_name, reporter_email, title, category, location, priority, description):
    """Insert a new complaint belonging to a user and return its unique complaint ID."""
    conn = get_db_connection()
    try:
        tracking_code = generate_tracking_code(conn)
        conn.execute(
            """
            INSERT INTO complaints (
                tracking_code, user_id, title, category, location, priority,
                description, reporter_name, reporter_email,
                status, assigned_to, admin_response
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', 'Unassigned', '')
            """,
            (
                tracking_code,
                user_id,
                title.strip(),
                category.strip(),
                location.strip(),
                priority.strip(),
                description.strip(),
                reporter_name.strip(),
                reporter_email.strip().lower(),
            ),
        )
        conn.commit()
        return tracking_code
    finally:
        conn.close()


def get_complaint_stats(user_id=None):
    """Return aggregate complaint counts (filtered by user_id when provided)."""
    conn = get_db_connection()
    try:
        query = """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) AS pending,
                SUM(CASE WHEN status = 'In Progress' THEN 1 ELSE 0 END) AS in_progress,
                SUM(CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END) AS resolved
            FROM complaints
        """
        params = []
        if user_id is not None:
            query += " WHERE user_id = ?"
            params.append(user_id)

        row = conn.execute(query, params).fetchone()
        pending = row["pending"] or 0
        in_progress = row["in_progress"] or 0
        resolved = row["resolved"] or 0
        return {
            "total": row["total"] or 0,
            "pending": pending,
            "in_progress": in_progress,
            "resolved": resolved,
            "active": pending + in_progress,
        }
    finally:
        conn.close()


def get_complaints(user_id=None, status_filter="", category_filter="", assigned_filter="", search_query=""):
    """Fetch complaints from SQLite with optional user scope and filters."""
    conn = get_db_connection()
    try:
        query = """
            SELECT
                c.*,
                COALESCE(u.full_name, c.reporter_name) AS owner_name,
                COALESCE(u.email, c.reporter_email) AS owner_email
            FROM complaints c
            LEFT JOIN users u ON c.user_id = u.id
            WHERE 1=1
        """
        params = []

        if user_id is not None:
            query += " AND c.user_id = ?"
            params.append(user_id)

        if status_filter:
            query += " AND c.status = ?"
            params.append(status_filter)

        if category_filter:
            query += " AND c.category = ?"
            params.append(category_filter)

        if assigned_filter:
            query += " AND c.assigned_to = ?"
            params.append(assigned_filter)

        if search_query:
            like = f"%{search_query}%"
            query += (
                " AND (c.tracking_code LIKE ? OR c.title LIKE ? OR c.location LIKE ? "
                "OR COALESCE(u.full_name, c.reporter_name) LIKE ? "
                "OR c.description LIKE ? OR c.assigned_to LIKE ?)"
            )
            params.extend([like, like, like, like, like, like])

        query += " ORDER BY datetime(c.created_at) DESC, c.id DESC"
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_complaint_by_code(tracking_code):
    """Fetch a single complaint record joined with owner details."""
    conn = get_db_connection()
    try:
        row = conn.execute(
            """
            SELECT
                c.*,
                COALESCE(u.full_name, c.reporter_name) AS owner_name,
                COALESCE(u.email, c.reporter_email) AS owner_email
            FROM complaints c
            LEFT JOIN users u ON c.user_id = u.id
            WHERE UPPER(c.tracking_code) = UPPER(?)
            """,
            (tracking_code.strip(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def update_complaint_by_admin(tracking_code, new_status, assigned_admin_id, assigned_to, admin_response):
    """Update complaint status, assigned administrator, and admin response in SQLite."""
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            """
            UPDATE complaints
            SET status = ?,
                assigned_admin_id = ?,
                assigned_to = ?,
                admin_response = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE UPPER(tracking_code) = UPPER(?)
            """,
            (
                new_status.strip(),
                assigned_admin_id,
                assigned_to.strip() or "Unassigned",
                admin_response.strip(),
                tracking_code.strip(),
            ),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()
