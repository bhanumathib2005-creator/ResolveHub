"""Main Flask application for ResolveHub with Auth, Sessions, RBAC, and SQLite."""

from functools import wraps
import os
import re
from urllib.parse import urlparse
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from database import (
    ALLOWED_CATEGORIES,
    ALLOWED_PRIORITIES,
    ALLOWED_STATUSES,
    authenticate_user,
    create_complaint,
    create_user,
    get_admin_by_id,
    get_admin_users,
    get_complaint_by_code,
    get_complaint_stats,
    get_complaints,
    get_db_connection,
    get_user_by_email,
    get_user_by_id,
    init_db,
    update_complaint_by_admin,
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "resolvehub-dev-secret-change-in-production"
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Ensure SQLite Users & Complaints tables exist on startup.
init_db()


def is_safe_redirect_url(target):
    """Allow redirects only to relative paths within this application."""
    if not target:
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/")


@app.before_request
def load_logged_in_user():
    """Load the authenticated user from the session before every request."""
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
    else:
        user = get_user_by_id(user_id)
        if user is None:
            session.clear()
            g.user = None
        else:
            g.user = user


@app.context_processor
def inject_template_globals():
    """Provide current user and sidebar counts to all Jinja2 templates."""
    if g.user:
        scope_user_id = None if g.user["role"] == "admin" else g.user["id"]
        global_stats = get_complaint_stats(user_id=scope_user_id)
    else:
        global_stats = get_complaint_stats()
    return {
        "current_user": g.user,
        "global_stats": global_stats,
    }


def login_required(view):
    """Redirect unauthenticated visitors to the login page."""
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            flash("Please sign in to access that page.", "error")
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)
    return wrapped_view


def admin_required(view):
    """Restrict access strictly to authenticated administrators."""
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            flash("Please sign in as an administrator to continue.", "error")
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped_view


# ==========================================================================
# Public & Authentication Routes
# ==========================================================================

@app.route("/")
def home():
    """Render the SaaS landing page with aggregate SQLite statistics."""
    stats = get_complaint_stats()
    return render_template(
        "index.html",
        stats=stats,
        statuses=ALLOWED_STATUSES,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register a new standard user with securely hashed credentials."""
    if g.user is not None:
        target = "admin_dashboard" if g.user["role"] == "admin" else "dashboard"
        return redirect(url_for(target))

    form_data = {"full_name": "", "email": ""}

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        form_data = {"full_name": full_name, "email": email}

        errors = []
        if len(full_name) < 2 or len(full_name) > 80:
            errors.append("Full name must be between 2 and 80 characters.")
        if not EMAIL_REGEX.match(email):
            errors.append("Please enter a valid email address.")
        elif get_user_by_email(email):
            errors.append("An account with this email already exists.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters long.")
        if password != confirm_password:
            errors.append("Passwords do not match.")

        if errors:
            for err in errors:
                flash(err, "error")
        else:
            user = create_user(full_name, email, password)
            session.clear()
            session["user_id"] = user["id"]
            session["user_role"] = user["role"]
            flash(f"Welcome to ResolveHub, {user['full_name']}! Your account is ready.", "success")
            return redirect(url_for("dashboard"))

    return render_template("register.html", form_data=form_data)


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user or admin and initialize a session."""
    if g.user is not None:
        target = "admin_dashboard" if g.user["role"] == "admin" else "dashboard"
        return redirect(url_for(target))

    email_value = ""
    next_url = request.args.get("next", "")

    if request.method == "POST":
        email_value = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        next_url = request.form.get("next", "")

        if not email_value or not password:
            flash("Please enter both your email and password.", "error")
        else:
            user = authenticate_user(email_value, password)
            if user is None:
                flash("Invalid email or password.", "error")
            else:
                session.clear()
                session["user_id"] = user["id"]
                session["user_role"] = user["role"]
                flash(f"Signed in as {user['full_name']}.", "success")

                if is_safe_redirect_url(next_url):
                    return redirect(next_url)
                if user["role"] == "admin":
                    return redirect(url_for("admin_dashboard"))
                return redirect(url_for("dashboard"))

    return render_template("login.html", email=email_value, next_url=next_url)


@app.route("/logout", methods=["POST"])
def logout():
    """Clear the current user session and redirect to the login page."""
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("login"))


# ==========================================================================
# User Complaint Routes (Authenticated)
# ==========================================================================

@app.route("/dashboard")
@login_required
def dashboard():
    """Display complaints belonging strictly to the logged-in user."""
    status_filter = request.args.get("status", "").strip()
    category_filter = request.args.get("category", "").strip()
    search_query = request.args.get("q", "").strip()

    if status_filter and status_filter not in ALLOWED_STATUSES:
        status_filter = ""
    if category_filter and category_filter not in ALLOWED_CATEGORIES:
        category_filter = ""

    complaints = get_complaints(
        user_id=g.user["id"],
        status_filter=status_filter,
        category_filter=category_filter,
        search_query=search_query,
    )
    stats = get_complaint_stats(user_id=g.user["id"])

    return render_template(
        "dashboard.html",
        complaints=complaints,
        stats=stats,
        categories=ALLOWED_CATEGORIES,
        statuses=ALLOWED_STATUSES,
        selected_status=status_filter,
        selected_category=category_filter,
        search_query=search_query,
    )


@app.route("/submit", methods=["GET", "POST"])
@login_required
def submit_complaint():
    """Allow a logged-in user to submit a new complaint with a unique ID."""
    form_data = {
        "title": "",
        "category": ALLOWED_CATEGORIES[0],
        "location": "",
        "priority": "Medium",
        "description": "",
    }

    if request.method == "POST":
        form_data = {
            "title": request.form.get("title", "").strip(),
            "category": request.form.get("category", "").strip(),
            "location": request.form.get("location", "").strip(),
            "priority": request.form.get("priority", "Medium").strip(),
            "description": request.form.get("description", "").strip(),
        }

        errors = []
        if len(form_data["title"]) < 5 or len(form_data["title"]) > 150:
            errors.append("Complaint title must be between 5 and 150 characters.")
        if form_data["category"] not in ALLOWED_CATEGORIES:
            errors.append("Please select a valid category.")
        if len(form_data["location"]) < 2 or len(form_data["location"]) > 120:
            errors.append("Please enter a valid location (2 to 120 characters).")
        if form_data["priority"] not in ALLOWED_PRIORITIES:
            errors.append("Please select a valid priority level.")
        if len(form_data["description"]) < 15:
            errors.append("Please provide a detailed description (at least 15 characters).")

        if errors:
            for err in errors:
                flash(err, "error")
        else:
            tracking_code = create_complaint(
                user_id=g.user["id"],
                reporter_name=g.user["full_name"],
                reporter_email=g.user["email"],
                **form_data,
            )
            flash(
                f"Complaint submitted successfully! Your unique Complaint ID is {tracking_code}.",
                "success",
            )
            return redirect(
                url_for("complaint_detail", tracking_code=tracking_code, submitted="1")
            )

    return render_template(
        "submit.html",
        categories=ALLOWED_CATEGORIES,
        priorities=ALLOWED_PRIORITIES,
        form_data=form_data,
    )


def build_status_timeline(complaint):
    """Build the 4-stage progress timeline from a complaint's SQLite state."""
    status = complaint["status"]
    assigned_to = complaint.get("assigned_to") or "Unassigned"
    created_at = complaint.get("created_at") or ""
    updated_at = complaint.get("updated_at") or ""

    if status == "Resolved":
        states = ["completed", "completed", "completed", "completed"]
        progress_pct = 100
    elif status == "In Progress":
        states = ["completed", "completed", "active", "upcoming"]
        progress_pct = 66
    else:
        # Pending: submitted is completed, Under Review is active
        states = ["completed", "active", "upcoming", "upcoming"]
        progress_pct = 33

    review_note = (
        f"Assigned to {assigned_to} for evaluation."
        if assigned_to != "Unassigned"
        else "Queued for administrator review and assignment."
    )
    progress_note = (
        f"Actively being worked on by {assigned_to}."
        if status in ("In Progress", "Resolved")
        else "Pending active investigation."
    )
    resolved_note = (
        f"Resolved ({updated_at})."
        if status == "Resolved"
        else "Awaiting final resolution and admin response."
    )

    return {
        "progress_pct": progress_pct,
        "steps": [
            {
                "number": 1,
                "label": "Complaint Submitted",
                "state": states[0],
                "timestamp": created_at,
                "detail": f"Registered under ID {complaint['tracking_code']}.",
            },
            {
                "number": 2,
                "label": "Under Review",
                "state": states[1],
                "timestamp": updated_at if states[1] == "completed" else "",
                "detail": review_note,
            },
            {
                "number": 3,
                "label": "In Progress",
                "state": states[2],
                "timestamp": updated_at if status == "In Progress" else "",
                "detail": progress_note,
            },
            {
                "number": 4,
                "label": "Resolved",
                "state": states[3],
                "timestamp": updated_at if status == "Resolved" else "",
                "detail": resolved_note,
            },
        ],
    }


@app.route("/track")
@login_required
def track_complaint():
    """Look up a complaint by ID with timeline; enforce user privacy."""
    code = request.args.get("code", "").strip().upper()
    complaint = None
    timeline = None
    searched = bool(code)
    access_denied = False

    scope_user_id = None if g.user["role"] == "admin" else g.user["id"]
    recent_complaints = get_complaints(user_id=scope_user_id)[:5]

    if code:
        candidate = get_complaint_by_code(code)
        if candidate:
            if g.user["role"] == "admin" or candidate["user_id"] == g.user["id"]:
                complaint = candidate
                timeline = build_status_timeline(complaint)
            else:
                access_denied = True
                flash(
                    "Access denied: you do not have permission to view another user's private complaint.",
                    "error",
                )

    status_code = 403 if access_denied else 200
    return (
        render_template(
            "track.html",
            code=code,
            complaint=complaint,
            timeline=timeline,
            searched=searched,
            access_denied=access_denied,
            recent_complaints=recent_complaints,
        ),
        status_code,
    )


@app.route("/complaints/<tracking_code>")
@login_required
def complaint_detail(tracking_code):
    """Display full complaint details; enforce ownership for non-admin users."""
    complaint = get_complaint_by_code(tracking_code)
    if not complaint:
        abort(404)

    if g.user["role"] != "admin" and complaint["user_id"] != g.user["id"]:
        abort(403)

    admins = get_admin_users() if g.user["role"] == "admin" else []
    timeline = build_status_timeline(complaint)

    return render_template(
        "complaint_detail.html",
        complaint=complaint,
        timeline=timeline,
        statuses=ALLOWED_STATUSES,
        admins=admins,
    )


# ==========================================================================
# Protected Admin Routes
# ==========================================================================

@app.route("/admin")
@admin_required
def admin_dashboard():
    """Admin portal displaying all user complaints with filters and assignment info."""
    status_filter = request.args.get("status", "").strip()
    category_filter = request.args.get("category", "").strip()
    assigned_filter = request.args.get("assigned_to", "").strip()
    search_query = request.args.get("q", "").strip()

    if status_filter and status_filter not in ALLOWED_STATUSES:
        status_filter = ""
    if category_filter and category_filter not in ALLOWED_CATEGORIES:
        category_filter = ""

    complaints = get_complaints(
        user_id=None,
        status_filter=status_filter,
        category_filter=category_filter,
        assigned_filter=assigned_filter,
        search_query=search_query,
    )
    stats = get_complaint_stats()
    admins = get_admin_users()

    return render_template(
        "admin_dashboard.html",
        complaints=complaints,
        stats=stats,
        categories=ALLOWED_CATEGORIES,
        statuses=ALLOWED_STATUSES,
        admins=admins,
        selected_status=status_filter,
        selected_category=category_filter,
        selected_assignee=assigned_filter,
        search_query=search_query,
    )


@app.route("/admin/complaints/<tracking_code>/update", methods=["POST"])
@admin_required
def admin_update_complaint(tracking_code):
    """Allow an admin to update status, assign an admin, and save an admin response."""
    complaint = get_complaint_by_code(tracking_code)
    if not complaint:
        abort(404)

    new_status = request.form.get("status", "").strip()
    assigned_admin_raw = request.form.get("assigned_admin_id", "").strip()
    admin_response = request.form.get("admin_response", "").strip()
    return_to = request.form.get("return_to", "detail").strip()

    errors = []
    if new_status not in ALLOWED_STATUSES:
        errors.append("Please choose a valid complaint status.")

    assigned_admin_id = None
    assigned_to = "Unassigned"
    if assigned_admin_raw:
        try:
            admin_id_int = int(assigned_admin_raw)
        except ValueError:
            errors.append("Invalid administrator selected.")
        else:
            admin_user = get_admin_by_id(admin_id_int)
            if not admin_user:
                errors.append("Selected assignee must be a valid administrator.")
            else:
                assigned_admin_id = admin_user["id"]
                assigned_to = admin_user["full_name"]

    if len(admin_response) > 2000:
        errors.append("Admin response must be 2000 characters or fewer.")
    if new_status == "Resolved" and not admin_response:
        errors.append("Please add an admin response when marking a complaint as Resolved.")

    if errors:
        for err in errors:
            flash(err, "error")
    else:
        update_complaint_by_admin(
            complaint["tracking_code"],
            new_status,
            assigned_admin_id,
            assigned_to,
            admin_response,
        )
        flash(
            f"Complaint {complaint['tracking_code']} updated — Status: {new_status}, Assigned Admin: {assigned_to}.",
            "success",
        )

    if return_to == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("complaint_detail", tracking_code=complaint["tracking_code"]))


# ==========================================================================
# Health Check & Error Handlers
# ==========================================================================

@app.route("/api/health")
def health_check():
    """Verify Flask server and SQLite database connectivity."""
    conn = get_db_connection()
    try:
        conn.execute("SELECT 1").fetchone()
        stats = get_complaint_stats()
        return jsonify(
            {
                "status": "ok",
                "database": "connected",
                "stats": stats,
            }
        )
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500
    finally:
        conn.close()


@app.errorhandler(403)
def forbidden(_error):
    """Render an access-denied page when a non-admin visits protected routes."""
    return render_template("403.html"), 403


@app.errorhandler(404)
def page_not_found(_error):
    """Render a clean 404 page when a complaint or route is missing."""
    return render_template("404.html"), 404


@app.errorhandler(500)
def internal_error(_error):
    """Render a safe error response on unexpected server failures."""
    return render_template("404.html", error_title="Server Error", error_message="An unexpected error occurred. Please try again."), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
