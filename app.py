
import os
from datetime import date, timedelta
from functools import wraps
from uuid import uuid4
import json
import certifi
import ssl
import re

from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

import psycopg2
from dotenv import load_dotenv
from flask import (
    Flask, jsonify, redirect, render_template, request, url_for,
    send_from_directory,
)
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

load_dotenv()

app = Flask(__name__)

app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)

if not app.config["JWT_SECRET_KEY"]:
    raise RuntimeError("JWT_SECRET_KEY is missing from .env")

jwt = JWTManager(app)

# Issue attachment storage. 
UPLOAD_FOLDER = os.path.join(app.root_path, "uploads", "issues")
ALLOWED_ATTACHMENT_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "webp", "pdf",
    "txt", "log", "csv", "doc", "docx", "xls", "xlsx",
}
MAX_ATTACHMENT_SIZE = 10 * 1024 * 1024  
app.config["MAX_CONTENT_LENGTH"] = MAX_ATTACHMENT_SIZE
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ROLES = ("Admin", "Project Manager", "Developer", "Tester")
ISSUE_TYPES = (
    "Bug", "Feature Request","Enhancement","Technical Debt",
)

SEVERITIES = (
    "Critical","High","Medium","Low",
)

PRIORITIES = (
    "P1","P2","P3","P4",)

PRIORITY_DESCRIPTIONS = {
    "P1": "Fix immediately","P2": "Fix soon","P3": "Fix when possible","P4": "Low-priority fix",}
STATUSES = ("Open", "In Progress", "Testing", "Resolved", "Closed")

WORKFLOW_TRANSITIONS = {
    "Open": ("In Progress",),
    "In Progress": ("Testing",),
    "Testing": ("Resolved",),
    "Resolved": ("Closed",),
    "Closed": (),
}

SPRINT_LANES = {
    "To Do": ("Open",),
    "In Progress": ("In Progress", "Testing"),
    "Done": ("Resolved", "Closed"),
}
ROLE_HOME = {
    "Admin": "/admin-dashboard",
    "Project Manager": "/manager-dashboard",
    "Developer": "/developer-dashboard",
    "Tester": "/tester-dashboard",
}

def get_db_connection():
    return psycopg2.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=os.getenv("DB_PORT", "5432"),
        dbname=os.getenv("DB_NAME", "bugflow_db"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
    )


def current_user_id():
    return int(get_jwt_identity())


def roles_required(*required_roles):
    def decorator(view_function):
        @wraps(view_function)
        @jwt_required()
        def wrapper(*args, **kwargs):
            if get_jwt().get("role") not in required_roles:
                return jsonify({"message": "Access forbidden."}), 403
            return view_function(*args, **kwargs)
        return wrapper
    return decorator


def role_required(required_role):
    return roles_required(required_role)


def get_scope(role, user_id):
    """Return a safe SQL filter for each user's own work."""
    if role == "Project Manager":
        return (
            "i.project_id IN "
            "(SELECT project_id FROM public.projects WHERE manager_id = %s)",
            (user_id,),
        )
    if role == "Developer":
        return "i.assigned_to = %s", (user_id,)
    if role == "Tester":
        return "i.reported_by = %s", (user_id,)
    return "", ()


def can_access_issue(cursor, issue_id, user_id, role):
    """Apply BugFlow's existing issue visibility rules to collaboration APIs."""
    cursor.execute(
        """
        SELECT i.project_id, i.reported_by, i.assigned_to, p.manager_id
        FROM public.issues i
        JOIN public.projects p ON p.project_id = i.project_id
        WHERE i.issue_id = %s
        """,
        (issue_id,),
    )
    issue = cursor.fetchone()
    if issue is None:
        return False, None

    if role == "Admin":
        return True, issue
    if role == "Project Manager" and issue[3] == user_id:
        return True, issue
    if role == "Developer" and issue[2] == user_id:
        return True, issue
    if role == "Tester" and issue[1] == user_id:
        return True, issue
    return False, issue
def can_access_project(cursor, project_id, user_id, role):
    """Check whether a user can view a project's sprint workspace."""

    cursor.execute(
        """
        SELECT manager_id
        FROM public.projects
        WHERE project_id = %s
        """,
        (project_id,)
    )

    project = cursor.fetchone()

    if project is None:
        return False

    if role == "Admin":
        return True

    if role == "Project Manager":
        return project[0] == user_id

    if role == "Developer":
        cursor.execute(
            """
            SELECT 1
            FROM public.issues
            WHERE project_id = %s
              AND assigned_to = %s
            LIMIT 1
            """,
            (project_id, user_id)
        )
        return cursor.fetchone() is not None

    if role == "Tester":
        cursor.execute(
            """
            SELECT 1
            FROM public.issues
            WHERE project_id = %s
              AND reported_by = %s
            LIMIT 1
            """,
            (project_id, user_id)
        )
        return cursor.fetchone() is not None

    return False

def add_issue_activity(cursor, issue_id, actor_id, activity_type, description):
    cursor.execute(
        """
        INSERT INTO public.issue_activities
            (issue_id, actor_id, activity_type, description)
        VALUES (%s, %s, %s, %s)
        """,
        (issue_id, actor_id, activity_type, description),
    )


def allowed_attachment(filename):
    return (
        bool(filename)
        and "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_ATTACHMENT_EXTENSIONS
    )


ISSUE_SELECT = """
    SELECT
        i.issue_id,
        i.title,
        i.description,
        i.issue_type,
        i.severity,
        i.priority,
        ws.state_name,
        i.project_id,
        p.project_name,
        i.assigned_to,
        COALESCE(a.full_name, 'Unassigned'),
        i.reported_by,
        i.created_at,
        i.updated_at,
        i.affected_module,
        i.business_impact,
        COALESCE(r.full_name, 'Former user') AS reported_by_name
    FROM public.issues AS i
    JOIN public.projects AS p
        ON p.project_id = i.project_id
    JOIN public.workflow_states AS ws
        ON ws.state_id = i.state_id
    LEFT JOIN public.users AS a
        ON a.user_id = i.assigned_to
    LEFT JOIN public.users AS r
        ON r.user_id = i.reported_by"""


def issue_to_dict(row):
    return {
        "issue_id": row[0],
        "issue_code": f"BUG{row[0]:03d}",
        "title": row[1],
        "description": row[2] or "",
        "issue_type": row[3] or "Bug",
        "severity": row[4] or "Medium",
        "priority": row[5] or "P3",
        "priority_description": PRIORITY_DESCRIPTIONS.get(
            row[5], "Fix when possible"
        ),
        "status": row[6],
        "project_id": row[7],
        "project_name": row[8],
        "assigned_to": row[9],
        "assigned_to_name": row[10],
        "reported_by": row[11],
        "created_at": row[12].isoformat() if row[12] else None,
        "updated_at": row[13].isoformat() if row[13] else None,
        "affected_module": row[14] or "",
        "business_impact": row[15] or "",
        "reported_by_name": row[16] or "Former user",
    }


def github_api_get(url):
    """Retrieve repository information from the GitHub REST API."""

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "BugFlow",
        "X-GitHub-Api-Version": "2026-03-10"
    }

    github_token = os.getenv("GITHUB_TOKEN", "").strip()

    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    req = Request(
        url,
        headers=headers,
        method="GET"
    )

    try:
        ssl_context = ssl.create_default_context(cafile=certifi.where())

        with urlopen(req, timeout=15, context=ssl_context) as response:
            return json.loads(
                response.read().decode("utf-8")
            )

    except HTTPError as error:

        if error.code == 404:
            raise ValueError(
                "Repository not found or not accessible."
            )

        if error.code in (401, 403, 429):
            raise RuntimeError(
                "GitHub denied the request or rate limit was reached."
            )

        raise RuntimeError(
            f"GitHub returned HTTP {error.code}."
        )

    except URLError:
        raise RuntimeError(
            "Could not connect to GitHub."
        )

    except json.JSONDecodeError:
        raise RuntimeError(
            "Invalid response received from GitHub."
        )

def safe_db_error(message):
    app.logger.exception(message)
    return jsonify({"message": message}), 500


@app.route("/")
def home():
    return render_template("login.html")


@app.route("/register-page")
def register_page():
    return render_template("register.html")


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html", expected_role="")


@app.route("/admin-dashboard")
def admin_dashboard():
    return render_template(
        "dashboard.html",
        expected_role="Admin",
        page_name="Dashboard",
    )


@app.route("/manager-dashboard")
def manager_dashboard():
    return render_template(
        "dashboard.html",
        expected_role="Project Manager",
        page_name="Dashboard",
    )


@app.route("/developer-dashboard")
def developer_dashboard():
    return render_template(
        "dashboard.html",
        expected_role="Developer",
        page_name="Dashboard",
    )


@app.route("/tester-dashboard")
def tester_dashboard():
    return render_template(
        "dashboard.html",
        expected_role="Tester",
        page_name="Dashboard",
    )


@app.route("/issues")
def issues_page():
    return render_template("issues.html", page_name="Issues")


@app.route("/sprints")
def sprints_page():
    return render_template(
        "sprints.html",
        page_name="Sprints"
    )


@app.route("/backlog")
def backlog_page():
    return render_template(
        "sprints.html",
        page_name="Backlog",
        initial_view="backlog"
    )


@app.route("/issues/<int:issue_id>")
def issue_detail_page(issue_id):
    return render_template(
        "issue_detail.html",
        page_name="Issue Details",
        issue_id=issue_id,
    )


@app.route("/projects")
def projects_page():
    return render_template("workspace.html", page_name="Projects")


@app.route("/users")
def users_page():
    return render_template("workspace.html", page_name="Users")


@app.route("/reports")
def reports_page():
    return render_template("workspace.html", page_name="Reports")


@app.route("/analytics")
def analytics_page():
    return render_template(
        "analytics.html",
        page_name="Analytics"
    )
@app.route("/github")
def github_page():
    return render_template("github.html")


@app.route("/ci-cd")
def cicd_page():
    return render_template("ci_cd.html")

@app.route("/settings")
def settings_page():
    return render_template("workspace.html", page_name="Settings")


@app.route("/database")
def database_page():
    return render_template("database.html", page_name="Database")

@app.route("/comments")
def comments_page():
    return render_template("workspace.html", page_name="Comments")


@app.route("/my-tests")
def my_tests_page():
    return render_template("workspace.html", page_name="My Tests")


@app.route("/db-test")
def db_test():
    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM public.issues")
            count = cursor.fetchone()[0]
        return jsonify({"database": "connected", "total_issues": count})
    except psycopg2.Error:
        return safe_db_error("Database connection failed. Check PostgreSQL and .env.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/profile")
@jwt_required()
def profile():
    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT user_id, full_name, email, role, created_at
                FROM public.users
                WHERE user_id = %s
                """,
                (current_user_id(),),
            )
            row = cursor.fetchone()

        if row is None:
            return jsonify({"message": "User not found."}), 404

        if row[3] not in ROLES:
            return jsonify({"message": "Invalid user role."}), 403

        return jsonify({
            "user_id": row[0],
            "full_name": row[1],
            "email": row[2],
            "role": row[3],
            "created_at": row[4].isoformat() if row[4] else None,
            "dashboard_url": ROLE_HOME[row[3]],
        })
    except psycopg2.Error:
        return safe_db_error("Could not load the profile.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    full_name = str(data.get("full_name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not full_name or not email or not isinstance(password, str) or not password:
        return jsonify({
            "message": "Full name, email, and password are required."
        }), 400

    if len(password) < 8:
        return jsonify({
            "message": "Password must contain at least 8 characters."
        }), 400

    connection = None
    try:
        connection = get_db_connection()
        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT user_id FROM public.users WHERE email = %s",
                    (email,),
                )
                if cursor.fetchone():
                    return jsonify({
                        "message": "This email is already registered."
                    }), 409

                cursor.execute(
                    """
                    INSERT INTO public.users
                        (full_name, email, password_hash, role)
                    VALUES (%s, %s, %s, 'Tester')
                    RETURNING user_id
                    """,
                    (full_name, email, generate_password_hash(password)),
                )
                user_id = cursor.fetchone()[0]

        return jsonify({
            "message": "Registration successful.",
            "user_id": user_id,
            "full_name": full_name,
            "email": email,
            "role": "Tester",
        }), 201
    except psycopg2.Error:
        return safe_db_error("Registration failed because of a database error.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not email or not isinstance(password, str) or not password:
        return jsonify({"message": "Email and password are required."}), 400

    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT user_id, full_name, email, password_hash, role
                FROM public.users
                WHERE email = %s
                """,
                (email,),
            )
            user = cursor.fetchone()
    except psycopg2.Error:
        return safe_db_error("Login failed because of a database error.")
    finally:
        if connection is not None:
            connection.close()

    if user is None or user[4] not in ROLES:
        return jsonify({"message": "Invalid email or password."}), 401

    try:
        valid_password = check_password_hash(user[3], password)
    except (ValueError, TypeError):
        valid_password = False

    if not valid_password:
        return jsonify({"message": "Invalid email or password."}), 401

    token = create_access_token(
        identity=str(user[0]),
        additional_claims={"role": user[4], "email": user[2]},
    )

    return jsonify({
        "message": "Login successful.",
        "access_token": token,
        "redirect_url": ROLE_HOME[user[4]],
        "user": {
            "user_id": user[0],
            "full_name": user[1],
            "email": user[2],
            "role": user[4],
        },
    })


@app.route("/api/dashboard")
@jwt_required()
def dashboard_data():
    connection = None
    user_id = current_user_id()

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT full_name, email, role
                FROM public.users
                WHERE user_id = %s
                """,
                (user_id,),
            )
            user = cursor.fetchone()

            if user is None or user[2] not in ROLES:
                return jsonify({"message": "User or role not found."}), 404

            role = user[2]
            scope_sql, params = get_scope(role, user_id)
            where_clause = f"WHERE {scope_sql}" if scope_sql else ""

            cursor.execute(
                f"""
                SELECT
                    COUNT(*),
                    COUNT(*) FILTER (WHERE ws.state_name = 'Open'),
                    COUNT(*) FILTER (WHERE ws.state_name = 'In Progress'),
                    COUNT(*) FILTER (WHERE ws.state_name = 'Testing'),
                    COUNT(*) FILTER (WHERE ws.state_name = 'Resolved'),
                    COUNT(*) FILTER (WHERE ws.state_name = 'Closed')
                FROM public.issues i
                JOIN public.workflow_states ws
                    ON ws.state_id = i.state_id
                JOIN public.projects p
                    ON p.project_id = i.project_id
                {where_clause}
                """,
                params,
            )
            counts = cursor.fetchone()

            cursor.execute("SELECT COUNT(*) FROM public.users")
            total_users = cursor.fetchone()[0]

            if role == "Admin":
                cursor.execute("SELECT COUNT(*) FROM public.projects")
            elif role == "Project Manager":
                cursor.execute(
                    """
                    SELECT COUNT(*)
                    FROM public.projects
                    WHERE manager_id = %s
                    """,
                    (user_id,),
                )
            else:
                project_scope = (
                    "WHERE i.assigned_to = %s"
                    if role == "Developer"
                    else "WHERE i.reported_by = %s"
                )
                cursor.execute(
                    f"""
                    SELECT COUNT(DISTINCT i.project_id)
                    FROM public.issues i
                    {project_scope}
                    """,
                    (user_id,),
                )

            project_count = cursor.fetchone()[0]

            if role == "Admin":
                stats = [
                    {"label": "Total Users", "value": total_users, "tone": "blue"},
                    {"label": "Total Projects", "value": project_count, "tone": "blue"},
                    {"label": "Total Issues", "value": counts[0], "tone": "blue"},
                    {"label": "Open Issues", "value": counts[1], "tone": "red"},
                ]
            elif role == "Project Manager":
                stats = [
                    {"label": "My Projects", "value": project_count, "tone": "blue"},
                    {"label": "Project Issues", "value": counts[0], "tone": "blue"},
                    {"label": "Open Issues", "value": counts[1], "tone": "red"},
                    {"label": "In Progress", "value": counts[2], "tone": "amber"},
                ]
            elif role == "Developer":
                stats = [
                    {"label": "Assigned Issues", "value": counts[0], "tone": "blue"},
                    {"label": "In Progress", "value": counts[2], "tone": "amber"},
                    {"label": "Resolved", "value": counts[4], "tone": "green"},
                    {"label": "Closed", "value": counts[5], "tone": "green"},
                ]
            else:
                stats = [
                    {"label": "Reported Issues", "value": counts[0], "tone": "blue"},
                    {"label": "Testing", "value": counts[3], "tone": "amber"},
                    {"label": "Resolved", "value": counts[4], "tone": "green"},
                    {"label": "Closed", "value": counts[5], "tone": "green"},
                ]

            recent_query = ISSUE_SELECT

            if scope_sql:
                recent_query += f" WHERE {scope_sql}"

            recent_query += " ORDER BY i.issue_id ASC LIMIT 8"

            cursor.execute(recent_query, params)
            recent_rows = cursor.fetchall()

        return jsonify({
            "user": {
                "user_id": user_id,
                "full_name": user[0],
                "email": user[1],
                "role": role,
            },
            "dashboard_url": ROLE_HOME[role],
            "stats": stats,
            "status_breakdown": {
                "open": counts[1],
                "in_progress": counts[2],
                "testing": counts[3],
                "resolved": counts[4],
                "closed": counts[5],
            },
            "recent_issues": [
                issue_to_dict(row)
                for row in recent_rows
            ],
        })

    except psycopg2.Error:
        app.logger.exception("Dashboard data could not be loaded")
        return jsonify({
            "message": "Could not load dashboard data."
        }), 500

    finally:
        if connection is not None:
            connection.close()

@app.route("/api/users", methods=["GET"])
@role_required("Admin")
def get_users():
    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT user_id, full_name, email, role, created_at
                FROM public.users
                ORDER BY user_id
                """
            )
            rows = cursor.fetchall()

        return jsonify([
            {
                "user_id": row[0],
                "full_name": row[1],
                "email": row[2],
                "role": row[3],
                "created_at": row[4].isoformat() if row[4] else None,
            }
            for row in rows
        ])
    except psycopg2.Error:
        return safe_db_error("Could not retrieve users.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/users", methods=["POST"])
@role_required("Admin")
def create_user():
    data = request.get_json(silent=True) or {}
    name = str(data.get("full_name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")
    role = data.get("role", "Tester")

    if not name or not email or not isinstance(password, str) or len(password) < 8:
        return jsonify({"message": "Name, email, and password (8+ characters) are required."}), 400
    if role not in ROLES:
        return jsonify({"message": "Invalid role."}), 400

    connection = None
    try:
        connection = get_db_connection()
        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO public.users (full_name, email, password_hash, role)
                    VALUES (%s, %s, %s, %s)
                    RETURNING user_id
                    """,
                    (name, email, generate_password_hash(password), role),
                )
                user_id = cursor.fetchone()[0]
        return jsonify({"message": "User created.", "user_id": user_id}), 201
    except psycopg2.errors.UniqueViolation:
        return jsonify({"message": "This email is already registered."}), 409
    except psycopg2.Error:
        return safe_db_error("Could not create user.")
    finally:
        if connection is not None:
            connection.close()

@app.route("/api/projects", methods=["GET"])
@jwt_required()
def get_projects():
    role = get_jwt().get("role")
    user_id = current_user_id()
    connection = None

    try:
        connection = get_db_connection()

        query = """
            SELECT
                p.project_id,
                p.project_name,
                p.description,
                p.manager_id,
                COALESCE(u.full_name, 'Unassigned')
            FROM public.projects p
            LEFT JOIN public.users u
                ON u.user_id = p.manager_id
        """
        params = ()

        if role == "Project Manager":
            query += " WHERE p.manager_id = %s"
            params = (user_id,)

        query += " ORDER BY p.project_id"

        with connection.cursor() as cursor:
            cursor.execute(query, params)
            rows = cursor.fetchall()

        return jsonify([
            {
                "project_id": row[0],
                "project_name": row[1],
                "description": row[2] or "",
                "manager_id": row[3],
                "manager_name": row[4],
            }
            for row in rows
        ])

    except psycopg2.Error:
        app.logger.exception("Could not retrieve projects")
        return jsonify({
            "message": "Could not retrieve projects."
        }), 500

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/projects", methods=["POST"])
@roles_required("Admin", "Project Manager")
def create_project():
    data = request.get_json(silent=True) or {}

    name = str(data.get("project_name", "")).strip()
    description = str(data.get("description", "")).strip()

    role = get_jwt().get("role")
    manager_id = (
        current_user_id()
        if role == "Project Manager"
        else data.get("manager_id")
    )

    if not name:
        return jsonify({
            "message": "Project name is required."
        }), 400

    if len(name) > 150:
        return jsonify({
            "message": "Project name cannot exceed 150 characters."
        }), 400

    if manager_id not in (None, ""):
        try:
            manager_id = int(manager_id)
        except (ValueError, TypeError):
            return jsonify({
                "message": "Invalid project manager."
            }), 400
    else:
        manager_id = None

    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:
                if manager_id is not None:
                    cursor.execute(
                        """
                        SELECT user_id
                        FROM public.users
                        WHERE user_id = %s
                          AND role = 'Project Manager'
                        """,
                        (manager_id,),
                    )

                    if cursor.fetchone() is None:
                        return jsonify({
                            "message": (
                                "Choose an existing Project Manager."
                            )
                        }), 400

                cursor.execute(
                    """
                    INSERT INTO public.projects (
                        project_name,
                        description,
                        manager_id
                    )
                    VALUES (%s, %s, %s)
                    RETURNING project_id
                    """,
                    (name, description or None, manager_id),
                )

                project_id = cursor.fetchone()[0]

        return jsonify({
            "message": "Project created successfully.",
            "project_id": project_id,
        }), 201

    except psycopg2.Error:
        app.logger.exception("Could not create project")
        return jsonify({
            "message": "Could not create project."
        }), 500

    finally:
        if connection is not None:
            connection.close()


@app.route(
    "/api/projects/<int:project_id>/manager",
    methods=["PUT"],
)
@role_required("Admin")
def assign_project_manager(project_id):
    data = request.get_json(silent=True) or {}
    manager_id = data.get("manager_id")

    if manager_id in (None, ""):
        manager_id = None
    else:
        try:
            manager_id = int(manager_id)
        except (ValueError, TypeError):
            return jsonify({
                "message": "Invalid manager ID."
            }), 400

    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT project_id
                    FROM public.projects
                    WHERE project_id = %s
                    """,
                    (project_id,),
                )

                if cursor.fetchone() is None:
                    return jsonify({
                        "message": "Project not found."
                    }), 404

                if manager_id is not None:
                    cursor.execute(
                        """
                        SELECT user_id
                        FROM public.users
                        WHERE user_id = %s
                          AND role = 'Project Manager'
                        """,
                        (manager_id,),
                    )

                    if cursor.fetchone() is None:
                        return jsonify({
                            "message": (
                                "Choose an existing Project Manager."
                            )
                        }), 400

                cursor.execute(
                    """
                    UPDATE public.projects
                    SET manager_id = %s
                    WHERE project_id = %s
                    """,
                    (manager_id, project_id),
                )

        return jsonify({
            "message": "Project manager updated successfully.",
            "project_id": project_id,
            "manager_id": manager_id,
        })

    except psycopg2.Error:
        app.logger.exception("Could not assign project manager")
        return jsonify({
            "message": "Could not assign project manager."
        }), 500

    finally:
        if connection is not None:
            connection.close()


@app.route(
    "/api/projects/<int:project_id>",
    methods=["DELETE"],
)
@role_required("Admin")
def delete_project(project_id):
    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT project_name
                    FROM public.projects
                    WHERE project_id = %s
                    """,
                    (project_id,),
                )

                project = cursor.fetchone()

                if project is None:
                    return jsonify({
                        "message": "Project not found."
                    }), 404

                cursor.execute(
                    """
                    SELECT COUNT(*)
                    FROM public.issues
                    WHERE project_id = %s
                    """,
                    (project_id,),
                )

                linked_issues = cursor.fetchone()[0]

                if linked_issues > 0:
                    return jsonify({
                        "message": (
                            f"Cannot delete '{project[0]}': "
                            f"{linked_issues} issue(s) are linked to it. "
                            "Reassign the issues first."
                        )
                    }), 409

                cursor.execute(
                    """
                    DELETE FROM public.projects
                    WHERE project_id = %s
                    """,
                    (project_id,),
                )

        return jsonify({
            "message": (
                f"Project '{project[0]}' deleted successfully."
            )
        })

    except psycopg2.Error:
        app.logger.exception("Could not delete project")
        return jsonify({
            "message": "Could not delete project."
        }), 500

    finally:
        if connection is not None:
            connection.close()

@app.route("/api/developers", methods=["GET"])
@jwt_required()
def get_developers():
    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT user_id, full_name, email
                FROM public.users
                WHERE role = 'Developer'
                ORDER BY full_name
                """
            )
            rows = cursor.fetchall()
        return jsonify([
            {"user_id": r[0], "full_name": r[1], "email": r[2]}
            for r in rows
        ])
    except psycopg2.Error:
        return safe_db_error("Could not retrieve developers.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues", methods=["GET"])
@jwt_required()
def get_issues():
    role = get_jwt().get("role")
    user_id = current_user_id()
    scope_sql, params = get_scope(role, user_id)
    query = ISSUE_SELECT

    if scope_sql:
        query += f" WHERE {scope_sql}"
    query += " ORDER BY i.issue_id ASC"

    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(query, params)
            rows = cursor.fetchall()
        return jsonify([issue_to_dict(row) for row in rows])
    except psycopg2.Error:
        return safe_db_error("Could not retrieve issues.")
    finally:
        if connection is not None:
            connection.close()

@app.route("/api/issues", methods=["POST"])
@jwt_required()
def create_issue():

    data = request.get_json(silent=True) or {}

    title = str(data.get("title", "")).strip()
    description = str(data.get("description", "")).strip()
    issue_type = str(data.get("issue_type", "Bug")).strip()
    severity = str(data.get("severity", "Medium")).strip()
    priority = str(data.get("priority", "P3")).strip()
    affected_module = str(
        data.get("affected_module", "")
    ).strip()
    business_impact = str(
        data.get("business_impact", "")
    ).strip()

    try:
        project_id = int(data.get("project_id"))
    except (ValueError, TypeError):
        return jsonify({"message": "Select a valid project."}), 400

    if not title:
        return jsonify({"message": "Issue title is required."}), 400

    if not issue_type or issue_type not in ISSUE_TYPES:
        return jsonify({"message": "Select a valid issue type."}), 400

    if severity not in SEVERITIES:
        return jsonify({"message": "Select a valid severity."}), 400

    if priority not in PRIORITIES:
        return jsonify({"message": "Select a valid priority."}), 400

    if not affected_module:
        return jsonify({"message": "Affected module is required."}), 400

    if not business_impact:
        return jsonify({"message": "Business impact is required."}), 400

    role = get_jwt().get("role")

    assigned_to = None

    
    if role in ("Admin", "Project Manager"):
        assigned_value = data.get("assigned_to")

        if assigned_value not in (None, ""):
            try:
                assigned_to = int(assigned_value)
            except (ValueError, TypeError):
                return jsonify({"message": "Invalid developer ID."}), 400

    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT 1
                    FROM public.projects
                    WHERE project_id = %s
                    """,
                    (project_id,)
                )

                if cursor.fetchone() is None:
                    return jsonify({"message": "Project not found."}), 404

                if assigned_to is not None:

                    cursor.execute(
                        """
                        SELECT role
                        FROM public.users
                        WHERE user_id = %s
                        """,
                        (assigned_to,)
                    )

                    assigned_user = cursor.fetchone()

                    if (
                        assigned_user is None
                        or assigned_user[0] != "Developer"
                    ):
                        return jsonify({
                            "message": "Choose an existing Developer."
                        }), 400

                cursor.execute(
                    """
                    SELECT state_id
                    FROM public.workflow_states
                    WHERE state_name = 'Open'
                    """
                )

                open_state = cursor.fetchone()

                if open_state is None:
                    return jsonify({
                        "message": "Open workflow state is missing."
                    }), 500

                cursor.execute(
                    """
                    INSERT INTO public.issues (
                        project_id,
                        title,
                        description,
                        reported_by,
                        assigned_to,
                        state_id,
                        issue_type,
                        severity,
                        priority,
                        affected_module,
                        business_impact,
                        is_imported
                    )
                    VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, FALSE
                    )
                    RETURNING issue_id
                    """,
                    (
                        project_id,
                        title,
                        description or None,
                        current_user_id(),
                        assigned_to,
                        open_state[0],
                        issue_type,
                        severity,
                        priority,
                        affected_module,
                        business_impact,
                    )
                )

                issue_id = cursor.fetchone()[0]

                actor_id = current_user_id()
                add_issue_activity(
                    cursor, issue_id, actor_id, "created", "Issue created"
                )
                if assigned_to is not None:
                    cursor.execute(
                        "SELECT full_name FROM public.users WHERE user_id = %s",
                        (assigned_to,),
                    )
                    assigned_name = cursor.fetchone()[0]
                    add_issue_activity(
                        cursor, issue_id, actor_id, "assigned",
                        f"Assigned to {assigned_name}",
                    )

        return jsonify({
            "message": "Issue created successfully.",
            "issue_id": issue_id,
            "issue_code": f"BUG{issue_id:03d}",
        }), 201

    except psycopg2.Error:
        return safe_db_error("Could not create issue.")

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues/<int:issue_id>", methods=["PUT"])
@roles_required("Admin", "Project Manager")
def update_issue(issue_id):

    data = request.get_json(silent=True) or {}

    allowed = {
        "title",
        "description",
        "issue_type",
        "severity",
        "priority",
        "project_id",
        "affected_module",
        "business_impact",
    }

    updates = {
        key: data[key]
        for key in allowed
        if key in data
    }

    if not updates:
        return jsonify({
            "message": "No editable fields were supplied."
        }), 400

    if "title" in updates:
        updates["title"] = str(updates["title"]).strip()

        if not updates["title"]:
            return jsonify({"message": "Title cannot be empty."}), 400

    if "issue_type" in updates:
        if updates["issue_type"] not in ISSUE_TYPES:
            return jsonify({"message": "Invalid issue type."}), 400

    if "severity" in updates:
        if updates["severity"] not in SEVERITIES:
            return jsonify({"message": "Invalid severity."}), 400

    if "priority" in updates:
        if updates["priority"] not in PRIORITIES:
            return jsonify({"message": "Invalid priority."}), 400

    for field in ("affected_module", "business_impact"):
        if field in updates:
            updates[field] = str(updates[field]).strip()

            if not updates[field]:
                return jsonify({
                    "message": f"{field.replace('_', ' ').title()} cannot be empty."
                }), 400

    if "project_id" in updates:
        try:
            updates["project_id"] = int(updates["project_id"])
        except (ValueError, TypeError):
            return jsonify({"message": "Invalid project ID."}), 400

    columns = {
        "title": "title",
        "description": "description",
        "issue_type": "issue_type",
        "severity": "severity",
        "priority": "priority",
        "project_id": "project_id",
        "affected_module": "affected_module",
        "business_impact": "business_impact",
    }

    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:

                cursor.execute(
                    "SELECT issue_id FROM public.issues WHERE issue_id = %s",
                    (issue_id,),
                )
                existing_issue = cursor.fetchone()
                if existing_issue is None:
                    return jsonify({"message": "Issue not found."}), 404

                if "project_id" in updates:
                    cursor.execute(
                        """
                        SELECT 1
                        FROM public.projects
                        WHERE project_id = %s
                        """,
                        (updates["project_id"],)
                    )

                    if cursor.fetchone() is None:
                        return jsonify({
                            "message": "Project not found."
                        }), 404

                assignments = [
                    f"{columns[key]} = %s"
                    for key in updates
                ]

                values = list(updates.values())

                assignments.append(
                    "updated_at = CURRENT_TIMESTAMP"
                )

                values.append(issue_id)

                cursor.execute(
                    f"""
                    UPDATE public.issues
                    SET {", ".join(assignments)}
                    WHERE issue_id = %s
                    RETURNING issue_id
                    """,
                    values
                )

                result = cursor.fetchone()

                if result is None:
                    return jsonify({
                        "message": "Issue not found."
                    }), 404

                changed_fields = ", ".join(key.replace("_", " ") for key in updates)
                add_issue_activity(
                    cursor, issue_id, current_user_id(), "updated",
                    f"Issue details updated: {changed_fields}",
                )

        return jsonify({
            "message": "Issue updated successfully.",
            "issue_id": issue_id,
        })

    except psycopg2.Error:
        return safe_db_error("Could not update issue.")

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues/<int:issue_id>/assign", methods=["PUT"])
@roles_required("Admin", "Project Manager")
def assign_issue(issue_id):
    data = request.get_json(silent=True) or {}
    assigned_to = data.get("assigned_to")

    if assigned_to in (None, ""):
        assigned_to = None
    else:
        try:
            assigned_to = int(assigned_to)
        except (ValueError, TypeError):
            return jsonify({"message": "Invalid developer ID."}), 400

    connection = None
    try:
        connection = get_db_connection()
        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT assigned_to FROM public.issues WHERE issue_id = %s",
                    (issue_id,),
                )
                previous = cursor.fetchone()
                if previous is None:
                    return jsonify({"message": "Issue not found."}), 404
                previous_assigned_to = previous[0]

                if assigned_to is not None:
                    cursor.execute(
                        "SELECT role FROM public.users WHERE user_id = %s",
                        (assigned_to,),
                    )
                    person = cursor.fetchone()
                    if person is None or person[0] != "Developer":
                        return jsonify({"message": "Choose an existing Developer."}), 400

                cursor.execute(
                    """
                    SELECT state_id
                    FROM public.workflow_states
                    WHERE state_name = 'In Progress'
                    """
                )
                in_progress = cursor.fetchone()
                if in_progress is None:
                    return jsonify({"message": "In Progress state is missing."}), 500

                cursor.execute(
                    """
                    UPDATE public.issues AS i
                    SET
                        assigned_to = %s,
                        state_id = CASE
                            WHEN %s IS NOT NULL
                             AND (
                                SELECT state_name
                                FROM public.workflow_states
                                WHERE state_id = i.state_id
                             ) = 'Closed'
                            THEN %s
                            ELSE i.state_id
                        END,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE i.issue_id = %s
                    RETURNING i.issue_id
                    """,
                    (assigned_to, assigned_to, in_progress[0], issue_id),
                )
                result = cursor.fetchone()
                if result is None:
                    return jsonify({"message": "Issue not found."}), 404

                if previous_assigned_to != assigned_to:
                    if assigned_to is None:
                        assignment_text = "Issue unassigned"
                    else:
                        cursor.execute(
                            "SELECT full_name FROM public.users WHERE user_id = %s",
                            (assigned_to,),
                        )
                        assigned_name = cursor.fetchone()[0]
                        assignment_text = f"Assigned to {assigned_name}"
                    add_issue_activity(
                        cursor, issue_id, current_user_id(), "assigned",
                        assignment_text,
                    )

        return jsonify({
            "message": "Issue assigned successfully. A closed issue assigned to a developer is moved to In Progress.",
            "issue_id": issue_id,
        })
    except psycopg2.Error:
        return safe_db_error("Could not assign issue.")
    finally:
        if connection is not None:
            connection.close()


@app.route(
    "/api/issues/<int:issue_id>/workflow",
    methods=["GET"]
)
@jwt_required()
def get_issue_workflow(issue_id):

    connection = None

    user_id = current_user_id()
    role = get_jwt().get("role")

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            permitted, issue_ref = can_access_issue(
                cursor,
                issue_id,
                user_id,
                role
            )

            if issue_ref is None:
                return jsonify({
                    "message": "Issue not found."
                }), 404

            if not permitted:
                return jsonify({
                    "message": "You cannot access this issue."
                }), 403

            cursor.execute(
                """
                SELECT ws.state_name
                FROM public.issues i
                JOIN public.workflow_states ws
                    ON ws.state_id = i.state_id
                WHERE i.issue_id = %s
                """,
                (issue_id,)
            )

            result = cursor.fetchone()

            if result is None:
                return jsonify({
                    "message": "Issue not found."
                }), 404

            current_status = result[0]
            allowed_transitions = list(
                WORKFLOW_TRANSITIONS.get(current_status, ())
            )

        return jsonify({
            "issue_id": issue_id,
            "current_status": current_status,
            "allowed_transitions": allowed_transitions,
            "is_final": len(allowed_transitions) == 0
        })

    except psycopg2.Error:
        return safe_db_error("Could not retrieve workflow information.")

    finally:
        if connection is not None:
            connection.close()



@app.route(
    "/api/issues/<int:issue_id>/status",
    methods=["PUT"]
)
@roles_required("Admin", "Project Manager", "Developer", "Tester")
def update_issue_status(issue_id):

    data = request.get_json(silent=True) or {}

    new_status = str(
        data.get("status", "")
    ).strip()

    role = get_jwt().get("role")
    user_id = current_user_id()

    if new_status not in STATUSES:
        return jsonify({
            "message": "Select a valid workflow status."
        }), 400

    connection = None

    try:
        connection = get_db_connection()

        with connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT
                        i.assigned_to,
                        i.reported_by,
                        i.project_id,
                        ws.state_name
                    FROM public.issues i
                    JOIN public.workflow_states ws
                        ON ws.state_id = i.state_id
                    WHERE i.issue_id = %s
                    """,
                    (issue_id,)
                )

                issue = cursor.fetchone()

                if issue is None:
                    return jsonify({
                        "message": "Issue not found."
                    }), 404

                assigned_to = issue[0]
                reported_by = issue[1]
                project_id = issue[2]
                old_status = issue[3]

                
                if role == "Developer" and assigned_to != user_id:
                    return jsonify({
                        "message": (
                            "You can update only issues assigned to you."
                        )
                    }), 403

                if role == "Tester" and reported_by != user_id:
                    return jsonify({
                        "message": (
                            "You can update only issues reported by you."
                        )
                    }), 403

                if role == "Project Manager":

                    cursor.execute(
                        """
                        SELECT 1
                        FROM public.projects
                        WHERE project_id = %s
                          AND manager_id = %s
                        """,
                        (project_id, user_id)
                    )

                    if cursor.fetchone() is None:
                        return jsonify({
                            "message": (
                                "This issue is outside your projects."
                            )
                        }), 403

                allowed = WORKFLOW_TRANSITIONS.get(
                    old_status,
                    ()
                )

                if new_status == old_status:
                    return jsonify({
                        "message": "Issue is already in this status.",
                        "current_status": old_status,
                        "allowed_transitions": list(allowed)
                    }), 400

                if new_status not in allowed:

                    next_step = (
                        " or ".join(allowed)
                        if allowed
                        else "No further transition is allowed"
                    )

                    return jsonify({
                        "message": (
                            f"Invalid transition: {old_status} → {new_status}. "
                            f"Allowed next status: {next_step}."
                        ),
                        "current_status": old_status,
                        "allowed_transitions": list(allowed)
                    }), 409

                cursor.execute(
                    """
                    SELECT state_id
                    FROM public.workflow_states
                    WHERE state_name = %s
                    """,
                    (new_status,)
                )

                state = cursor.fetchone()

                if state is None:
                    return jsonify({
                        "message": "Workflow state not found."
                    }), 500

                cursor.execute(
                    """
                    UPDATE public.issues
                    SET
                        state_id = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE issue_id = %s
                    """,
                    (state[0], issue_id)
                )

                add_issue_activity(
                    cursor,
                    issue_id,
                    user_id,
                    "status",
                    f"Status changed from {old_status} to {new_status}"
                )

        return jsonify({
            "message": (
                f"Status successfully changed from "
                f"{old_status} to {new_status}."
            ),
            "issue_id": issue_id,
            "old_status": old_status,
            "status": new_status,
            "allowed_transitions": list(
                WORKFLOW_TRANSITIONS.get(new_status, ())
            )
        })

    except psycopg2.Error:
        return safe_db_error("Could not update issue status.")

    finally:
        if connection is not None:
            connection.close()

@app.route("/api/issues/<int:issue_id>", methods=["DELETE"])
@role_required("Admin")
def delete_issue(issue_id):
    connection = None
    try:
        connection = get_db_connection()
        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    DELETE FROM public.issues
                    WHERE issue_id = %s
                      AND COALESCE(is_imported, FALSE) = FALSE
                    RETURNING issue_id
                    """,
                    (issue_id,),
                )
                deleted = cursor.fetchone()

                if deleted is None:
                    cursor.execute(
                        "SELECT is_imported FROM public.issues WHERE issue_id = %s",
                        (issue_id,),
                    )
                    existing = cursor.fetchone()
                    if existing is None:
                        return jsonify({"message": "Issue not found."}), 404
                    return jsonify({
                        "message": "Imported issues are protected from deletion."
                    }), 403

        return jsonify({"message": "Issue deleted successfully."})
    except psycopg2.Error:
        return safe_db_error("Could not delete issue.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues/<int:issue_id>", methods=["GET"])
@jwt_required()
def get_issue_detail(issue_id):
    connection = None
    role = get_jwt().get("role")
    user_id = current_user_id()
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            permitted, issue_ref = can_access_issue(
                cursor, issue_id, user_id, role
            )
            if issue_ref is None:
                return jsonify({"message": "Issue not found."}), 404
            if not permitted:
                return jsonify({"message": "You cannot access this issue."}), 403

            cursor.execute(
                ISSUE_SELECT + " WHERE i.issue_id = %s",
                (issue_id,),
            )
            row = cursor.fetchone()
        return jsonify(issue_to_dict(row))
    except psycopg2.Error:
        return safe_db_error("Could not load issue details.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues/<int:issue_id>/comments", methods=["GET"])
@jwt_required()
def get_issue_comments(issue_id):
    connection = None
    role = get_jwt().get("role")
    user_id = current_user_id()
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            permitted, issue_ref = can_access_issue(
                cursor, issue_id, user_id, role
            )
            if issue_ref is None:
                return jsonify({"message": "Issue not found."}), 404
            if not permitted:
                return jsonify({"message": "You cannot access this issue."}), 403

            cursor.execute(
                """
                SELECT c.comment_id, c.comment_text, c.created_at,
                       c.author_id, COALESCE(u.full_name, 'Former user'),
                       COALESCE(u.role, 'User')
                FROM public.issue_comments c
                LEFT JOIN public.users u ON u.user_id = c.author_id
                WHERE c.issue_id = %s
                ORDER BY c.created_at ASC, c.comment_id ASC
                """,
                (issue_id,),
            )
            rows = cursor.fetchall()

        return jsonify([
            {
                "comment_id": row[0],
                "comment_text": row[1],
                "created_at": row[2].isoformat() if row[2] else None,
                "author_id": row[3],
                "author_name": row[4],
                "author_role": row[5],
            }
            for row in rows
        ])
    except psycopg2.Error:
        return safe_db_error("Could not load issue comments.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues/<int:issue_id>/comments", methods=["POST"])
@jwt_required()
def add_issue_comment(issue_id):
    data = request.get_json(silent=True) or {}
    comment_text = str(data.get("comment_text", "")).strip()
    if not comment_text:
        return jsonify({"message": "Write a comment before posting."}), 400
    if len(comment_text) > 5000:
        return jsonify({"message": "Comments cannot exceed 5000 characters."}), 400

    connection = None
    role = get_jwt().get("role")
    user_id = current_user_id()
    try:
        connection = get_db_connection()
        with connection:
            with connection.cursor() as cursor:
                permitted, issue_ref = can_access_issue(
                    cursor, issue_id, user_id, role
                )
                if issue_ref is None:
                    return jsonify({"message": "Issue not found."}), 404
                if not permitted:
                    return jsonify({"message": "You cannot comment on this issue."}), 403

                cursor.execute(
                    """
                    INSERT INTO public.issue_comments
                        (issue_id, author_id, comment_text)
                    VALUES (%s, %s, %s)
                    RETURNING comment_id, created_at
                    """,
                    (issue_id, user_id, comment_text),
                )
                row = cursor.fetchone()

                cursor.execute(
                    "SELECT full_name FROM public.users WHERE user_id = %s",
                    (user_id,),
                )
                author_name = cursor.fetchone()[0]

                add_issue_activity(
                    cursor, issue_id, user_id, "comment",
                    f"Comment added by {author_name}",
                )

        return jsonify({
            "message": "Comment posted successfully.",
            "comment": {
                "comment_id": row[0],
                "comment_text": comment_text,
                "created_at": row[1].isoformat() if row[1] else None,
                "author_id": user_id,
                "author_name": author_name,
                "author_role": role,
            },
        }), 201
    except psycopg2.Error:
        return safe_db_error("Could not post the comment.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues/<int:issue_id>/attachments", methods=["GET"])
@jwt_required()
def get_issue_attachments(issue_id):
    connection = None
    role = get_jwt().get("role")
    user_id = current_user_id()
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            permitted, issue_ref = can_access_issue(
                cursor, issue_id, user_id, role
            )
            if issue_ref is None:
                return jsonify({"message": "Issue not found."}), 404
            if not permitted:
                return jsonify({"message": "You cannot access this issue."}), 403

            cursor.execute(
                """
                SELECT a.attachment_id, a.original_filename, a.mime_type,
                       a.file_size, a.uploaded_at, a.uploaded_by,
                       COALESCE(u.full_name, 'Former user')
                FROM public.issue_attachments a
                LEFT JOIN public.users u ON u.user_id = a.uploaded_by
                WHERE a.issue_id = %s
                ORDER BY a.uploaded_at DESC, a.attachment_id DESC
                """,
                (issue_id,),
            )
            rows = cursor.fetchall()

        return jsonify([
            {
                "attachment_id": row[0],
                "original_filename": row[1],
                "mime_type": row[2] or "application/octet-stream",
                "file_size": row[3],
                "uploaded_at": row[4].isoformat() if row[4] else None,
                "uploaded_by": row[5],
                "uploaded_by_name": row[6],
                "download_url": f"/api/attachments/{row[0]}/download",
            }
            for row in rows
        ])
    except psycopg2.Error:
        return safe_db_error("Could not load attachments.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues/<int:issue_id>/attachments", methods=["POST"])
@jwt_required()
def upload_issue_attachment(issue_id):
    uploaded_file = request.files.get("file")
    if uploaded_file is None or not uploaded_file.filename:
        return jsonify({"message": "Choose a file to upload."}), 400

    original_filename = secure_filename(uploaded_file.filename)
    if not original_filename or not allowed_attachment(original_filename):
        return jsonify({
            "message": "File type not allowed. Upload an image, PDF, text, log, CSV, or Office document."
        }), 400

    connection = None
    role = get_jwt().get("role")
    user_id = current_user_id()
    saved_path = None
    try:
        connection = get_db_connection()
        with connection:
            with connection.cursor() as cursor:
                permitted, issue_ref = can_access_issue(
                    cursor, issue_id, user_id, role
                )
                if issue_ref is None:
                    return jsonify({"message": "Issue not found."}), 404
                if not permitted:
                    return jsonify({"message": "You cannot upload to this issue."}), 403

                extension = original_filename.rsplit(".", 1)[1].lower()
                stored_filename = f"{uuid4().hex}.{extension}"
                saved_path = os.path.join(UPLOAD_FOLDER, stored_filename)
                uploaded_file.save(saved_path)
                file_size = os.path.getsize(saved_path)

                cursor.execute(
                    """
                    INSERT INTO public.issue_attachments
                        (issue_id, uploaded_by, original_filename,
                         stored_filename, mime_type, file_size)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING attachment_id, uploaded_at
                    """,
                    (
                        issue_id, user_id, original_filename,
                        stored_filename,
                        uploaded_file.mimetype or "application/octet-stream",
                        file_size,
                    ),
                )
                row = cursor.fetchone()

                cursor.execute(
                    "SELECT full_name FROM public.users WHERE user_id = %s",
                    (user_id,),
                )
                uploader_name = cursor.fetchone()[0]
                add_issue_activity(
                    cursor, issue_id, user_id, "attachment",
                    f"Attachment added by {uploader_name}: {original_filename}",
                )

        return jsonify({
            "message": "Attachment uploaded successfully.",
            "attachment": {
                "attachment_id": row[0],
                "original_filename": original_filename,
                "uploaded_at": row[1].isoformat() if row[1] else None,
                "uploaded_by_name": uploader_name,
                "download_url": f"/api/attachments/{row[0]}/download",
            },
        }), 201
    except psycopg2.Error:
        if saved_path and os.path.exists(saved_path):
            os.remove(saved_path)
        return safe_db_error("Could not upload the attachment.")
    except OSError:
        if saved_path and os.path.exists(saved_path):
            os.remove(saved_path)
        app.logger.exception("Attachment storage error")
        return jsonify({"message": "Could not save the uploaded file."}), 500
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/attachments/<int:attachment_id>/download", methods=["GET"])
@jwt_required()
def download_issue_attachment(attachment_id):
    connection = None
    role = get_jwt().get("role")
    user_id = current_user_id()
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT attachment_id, issue_id, original_filename, stored_filename
                FROM public.issue_attachments
                WHERE attachment_id = %s
                """,
                (attachment_id,),
            )
            attachment = cursor.fetchone()
            if attachment is None:
                return jsonify({"message": "Attachment not found."}), 404

            permitted, issue_ref = can_access_issue(
                cursor, attachment[1], user_id, role
            )
            if not permitted:
                return jsonify({"message": "You cannot download this attachment."}), 403

            original_filename = attachment[2]
            stored_filename = attachment[3]

        return send_from_directory(
            UPLOAD_FOLDER,
            stored_filename,
            as_attachment=True,
            download_name=original_filename,
        )
    except psycopg2.Error:
        return safe_db_error("Could not download the attachment.")
    finally:
        if connection is not None:
            connection.close()


@app.route("/api/issues/<int:issue_id>/activities", methods=["GET"])
@jwt_required()
def get_issue_activities(issue_id):
    connection = None
    role = get_jwt().get("role")
    user_id = current_user_id()
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            permitted, issue_ref = can_access_issue(
                cursor, issue_id, user_id, role
            )
            if issue_ref is None:
                return jsonify({"message": "Issue not found."}), 404
            if not permitted:
                return jsonify({"message": "You cannot access this issue."}), 403

            cursor.execute(
                """
                SELECT a.activity_id, a.activity_type, a.description,
                       a.created_at, a.actor_id,
                       COALESCE(u.full_name, 'Former user')
                FROM public.issue_activities a
                LEFT JOIN public.users u ON u.user_id = a.actor_id
                WHERE a.issue_id = %s
                ORDER BY a.created_at DESC, a.activity_id DESC
                """,
                (issue_id,),
            )
            rows = cursor.fetchall()

        return jsonify([
            {
                "activity_id": row[0],
                "activity_type": row[1],
                "description": row[2],
                "created_at": row[3].isoformat() if row[3] else None,
                "actor_id": row[4],
                "actor_name": row[5],
            }
            for row in rows
        ])
    except psycopg2.Error:
        return safe_db_error("Could not load activity history.")
    finally:
        if connection is not None:
            connection.close()


@app.errorhandler(413)
def attachment_too_large(error):
    return jsonify({"message": "The upload is too large. Maximum file size is 10 MB."}), 413


@app.route("/api/sprints", methods=["GET"])
@jwt_required()
def get_sprints():

    connection = None

    user_id = current_user_id()
    role = get_jwt().get("role")

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    s.sprint_id,
                    s.project_id,
                    p.project_name,
                    s.sprint_name,
                    s.goal,
                    s.start_date,
                    s.end_date,
                    s.sprint_status,
                    COUNT(i.issue_id) AS total_issues,

                    COUNT(i.issue_id) FILTER (
                        WHERE ws.state_name IN ('Resolved', 'Closed')
                    ) AS completed,

                    COUNT(i.issue_id) FILTER (
                        WHERE ws.state_name IN ('In Progress', 'Testing')
                    ) AS in_progress

                FROM public.sprints s

                JOIN public.projects p
                    ON p.project_id = s.project_id

                LEFT JOIN public.sprint_issues si
                    ON si.sprint_id = s.sprint_id

                LEFT JOIN public.issues i
                    ON i.issue_id = si.issue_id

                LEFT JOIN public.workflow_states ws
                    ON ws.state_id = i.state_id

                GROUP BY
                    s.sprint_id,
                    s.project_id,
                    p.project_name,
                    s.sprint_name,
                    s.goal,
                    s.start_date,
                    s.end_date,
                    s.sprint_status,
                    s.created_at

                ORDER BY s.created_at DESC
                """
            )

            rows = cursor.fetchall()

            result = []

            for row in rows:

                if not can_access_project(
                    cursor,
                    row[1],
                    user_id,
                    role
                ):
                    continue

                total = row[8]
                completed = row[9]
                in_progress = row[10]

                result.append({
                    "sprint_id": row[0],
                    "project_id": row[1],
                    "project_name": row[2],
                    "sprint_name": row[3],
                    "goal": row[4] or "",
                    "start_date": row[5].isoformat(),
                    "end_date": row[6].isoformat(),
                    "sprint_status": row[7],
                    "total_issues": total,
                    "completed": completed,
                    "in_progress": in_progress,
                    "remaining": total - completed - in_progress
                })

        return jsonify(result)

    except psycopg2.Error:
        return safe_db_error("Could not retrieve sprints.")

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/sprints", methods=["POST"])
@roles_required("Admin", "Project Manager")
def create_sprint():

    data = request.get_json(silent=True) or {}

    sprint_name = str(
        data.get("sprint_name", "")
    ).strip()

    goal = str(data.get("goal", "")).strip()

    try:
        project_id = int(data.get("project_id"))
        start_date = date.fromisoformat(data.get("start_date", ""))
        end_date = date.fromisoformat(data.get("end_date", ""))

    except (ValueError, TypeError):
        return jsonify({
            "message": "Enter a valid project and sprint dates."
        }), 400

    if not sprint_name:
        return jsonify({
            "message": "Sprint name is required."
        }), 400

    if len(sprint_name) > 150:
        return jsonify({
            "message": "Sprint name cannot exceed 150 characters."
        }), 400

    if end_date < start_date:
        return jsonify({
            "message": "End date must be on or after start date."
        }), 400

    if len(goal) > 2000:
        return jsonify({
            "message": "Sprint goal is too long."
        }), 400

    role = get_jwt().get("role")
    user_id = current_user_id()

    connection = None

    try:
        connection = get_db_connection()

        with connection:

            with connection.cursor() as cursor:

                if not can_access_project(
                    cursor,
                    project_id,
                    user_id,
                    role
                ):
                    return jsonify({
                        "message": "You cannot create a sprint for this project."
                    }), 403

                today = date.today()

                if today < start_date:
                    sprint_status = "Planned"

                elif today > end_date:
                    sprint_status = "Completed"

                else:
                    sprint_status = "Active"

                cursor.execute(
                    """
                    INSERT INTO public.sprints (
                        project_id,
                        sprint_name,
                        goal,
                        start_date,
                        end_date,
                        sprint_status,
                        created_by
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    RETURNING sprint_id
                    """,
                    (
                        project_id,
                        sprint_name,
                        goal or None,
                        start_date,
                        end_date,
                        sprint_status,
                        user_id
                    )
                )

                sprint_id = cursor.fetchone()[0]

        return jsonify({
            "message": "Sprint created successfully.",
            "sprint_id": sprint_id
        }), 201

    except psycopg2.Error:
        return safe_db_error("Could not create sprint.")

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/sprints/<int:sprint_id>", methods=["PUT"])
@roles_required("Admin", "Project Manager")
def update_sprint(sprint_id):

    data = request.get_json(silent=True) or {}

    sprint_name = str(
        data.get("sprint_name", "")
    ).strip()

    goal = str(data.get("goal", "")).strip()

    try:
        start_date = date.fromisoformat(data.get("start_date", ""))
        end_date = date.fromisoformat(data.get("end_date", ""))

    except (ValueError, TypeError):
        return jsonify({
            "message": "Enter valid sprint dates."
        }), 400

    if not sprint_name:
        return jsonify({
            "message": "Sprint name is required."
        }), 400

    if end_date < start_date:
        return jsonify({
            "message": "End date must be on or after start date."
        }), 400

    if len(goal) > 2000:
        return jsonify({
            "message": "Sprint goal is too long."
        }), 400

    user_id = current_user_id()
    role = get_jwt().get("role")

    connection = None

    try:
        connection = get_db_connection()

        with connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT project_id
                    FROM public.sprints
                    WHERE sprint_id = %s
                    """,
                    (sprint_id,)
                )

                sprint = cursor.fetchone()

                if sprint is None:
                    return jsonify({
                        "message": "Sprint not found."
                    }), 404

                if not can_access_project(
                    cursor,
                    sprint[0],
                    user_id,
                    role
                ):
                    return jsonify({
                        "message": "You cannot edit this sprint."
                    }), 403

                today = date.today()

                if today < start_date:
                    sprint_status = "Planned"
                elif today > end_date:
                    sprint_status = "Completed"
                else:
                    sprint_status = "Active"

                cursor.execute(
                    """
                    UPDATE public.sprints
                    SET
                        sprint_name = %s,
                        goal = %s,
                        start_date = %s,
                        end_date = %s,
                        sprint_status = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE sprint_id = %s
                    """,
                    (
                        sprint_name,
                        goal or None,
                        start_date,
                        end_date,
                        sprint_status,
                        sprint_id
                    )
                )

        return jsonify({
            "message": "Sprint updated successfully."
        })

    except psycopg2.Error:
        return safe_db_error("Could not update sprint.")

    finally:
        if connection is not None:
            connection.close()



@app.route(
    "/api/projects/<int:project_id>/backlog",
    methods=["GET"]
)
@jwt_required()
def get_project_backlog(project_id):

    connection = None

    user_id = current_user_id()
    role = get_jwt().get("role")

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            if not can_access_project(
                cursor,
                project_id,
                user_id,
                role
            ):
                return jsonify({
                    "message": "You cannot access this project's backlog."
                }), 403

            query = ISSUE_SELECT + """
                WHERE i.project_id = %s

                AND NOT EXISTS (
                    SELECT 1
                    FROM public.sprint_issues si
                    WHERE si.issue_id = i.issue_id
                )
            """

            params = [project_id]

            if role == "Developer":
                query += " AND i.assigned_to = %s"
                params.append(user_id)

            elif role == "Tester":
                query += " AND i.reported_by = %s"
                params.append(user_id)

            query += " ORDER BY i.created_at DESC"

            cursor.execute(query, tuple(params))

            rows = cursor.fetchall()

        return jsonify([
            issue_to_dict(row)
            for row in rows
        ])

    except psycopg2.Error:
        return safe_db_error("Could not load the project backlog.")

    finally:
        if connection is not None:
            connection.close()



@app.route(
    "/api/sprints/<int:sprint_id>",
    methods=["GET"]
)
@jwt_required()
def get_sprint_board(sprint_id):

    connection = None

    user_id = current_user_id()
    role = get_jwt().get("role")

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    s.sprint_id,
                    s.project_id,
                    p.project_name,
                    s.sprint_name,
                    s.goal,
                    s.start_date,
                    s.end_date,
                    s.sprint_status
                FROM public.sprints s
                JOIN public.projects p
                    ON p.project_id = s.project_id
                WHERE s.sprint_id = %s
                """,
                (sprint_id,)
            )

            sprint = cursor.fetchone()

            if sprint is None:
                return jsonify({
                    "message": "Sprint not found."
                }), 404

            if not can_access_project(
                cursor,
                sprint[1],
                user_id,
                role
            ):
                return jsonify({
                    "message": "You cannot access this sprint."
                }), 403

            query = ISSUE_SELECT + """
                WHERE i.issue_id IN (
                    SELECT issue_id
                    FROM public.sprint_issues
                    WHERE sprint_id = %s
                )
            """

            params = [sprint_id]

            if role == "Developer":
                query += " AND i.assigned_to = %s"
                params.append(user_id)

            elif role == "Tester":
                query += " AND i.reported_by = %s"
                params.append(user_id)

            query += " ORDER BY i.issue_id"

            cursor.execute(query, tuple(params))

            issue_rows = cursor.fetchall()

        issues = [
            issue_to_dict(row)
            for row in issue_rows
        ]

        todo = [
            item for item in issues
            if item["status"] == "Open"
        ]

        in_progress = [
            item for item in issues
            if item["status"] in ("In Progress", "Testing")
        ]

        done = [
            item for item in issues
            if item["status"] in ("Resolved", "Closed")
        ]

        total = len(issues)

        return jsonify({
            "sprint": {
                "sprint_id": sprint[0],
                "project_id": sprint[1],
                "project_name": sprint[2],
                "sprint_name": sprint[3],
                "goal": sprint[4] or "",
                "start_date": sprint[5].isoformat(),
                "end_date": sprint[6].isoformat(),
                "sprint_status": sprint[7]
            },

            "stats": {
                "total_issues": total,
                "completed": len(done),
                "in_progress": len(in_progress),
                "remaining": len(todo)
            },

            "lanes": {
                "todo": todo,
                "in_progress": in_progress,
                "done": done
            }
        })

    except psycopg2.Error:
        return safe_db_error("Could not load the sprint board.")

    finally:
        if connection is not None:
            connection.close()



@app.route(
    "/api/sprints/<int:sprint_id>/issues",
    methods=["POST"]
)
@roles_required("Admin", "Project Manager")
def add_issue_to_sprint(sprint_id):

    data = request.get_json(silent=True) or {}

    issue_ids = data.get("issue_ids")

    if issue_ids is None:
        issue_ids = [data.get("issue_id")]

    if not isinstance(issue_ids, list) or not issue_ids:
        return jsonify({
            "message": "Select at least one issue."
        }), 400

    try:
        issue_ids = list(dict.fromkeys(
            int(value) for value in issue_ids
        ))
    except (ValueError, TypeError):
        return jsonify({
            "message": "Invalid issue selection."
        }), 400

    if len(issue_ids) > 100:
        return jsonify({
            "message": "Select no more than 100 issues at a time."
        }), 400

    user_id = current_user_id()
    role = get_jwt().get("role")

    connection = None

    try:
        connection = get_db_connection()

        with connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT project_id, sprint_name
                    FROM public.sprints
                    WHERE sprint_id = %s
                    """,
                    (sprint_id,)
                )

                sprint = cursor.fetchone()

                if sprint is None:
                    return jsonify({
                        "message": "Sprint not found."
                    }), 404

                project_id, sprint_name = sprint

                if not can_access_project(
                    cursor,
                    project_id,
                    user_id,
                    role
                ):
                    return jsonify({
                        "message": "You cannot modify this sprint."
                    }), 403

                added = []
                skipped = []

                for issue_id in issue_ids:

                    cursor.execute(
                        """
                        SELECT project_id, title
                        FROM public.issues
                        WHERE issue_id = %s
                        """,
                        (issue_id,)
                    )

                    issue = cursor.fetchone()

                    if issue is None or issue[0] != project_id:
                        skipped.append(issue_id)
                        continue

                    cursor.execute(
                        """
                        SELECT sprint_id
                        FROM public.sprint_issues
                        WHERE issue_id = %s
                        """,
                        (issue_id,)
                    )

                    existing = cursor.fetchone()

                    if existing is not None:
                        skipped.append(issue_id)
                        continue

                    cursor.execute(
                        """
                        INSERT INTO public.sprint_issues
                            (sprint_id, issue_id, added_by)
                        VALUES (%s, %s, %s)
                        """,
                        (sprint_id, issue_id, user_id)
                    )

                    issue_code = f"BUG{issue_id:03d}"

                    add_issue_activity(
                        cursor,
                        issue_id,
                        user_id,
                        "sprint",
                        f"{issue_code} added to {sprint_name}"
                    )

                    added.append(issue_id)

        return jsonify({
            "message": f"{len(added)} issue(s) added to the sprint.",
            "added": added,
            "skipped": skipped
        }), 201

    except psycopg2.Error:
        return safe_db_error("Could not add issues to the sprint.")

    finally:
        if connection is not None:
            connection.close()


# -------------------- Remove issue from sprint --------------------

@app.route(
    "/api/sprints/<int:sprint_id>/issues/<int:issue_id>",
    methods=["DELETE"]
)
@roles_required("Admin", "Project Manager")
def remove_issue_from_sprint(sprint_id, issue_id):

    user_id = current_user_id()
    role = get_jwt().get("role")

    connection = None

    try:
        connection = get_db_connection()

        with connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT project_id, sprint_name
                    FROM public.sprints
                    WHERE sprint_id = %s
                    """,
                    (sprint_id,)
                )

                sprint = cursor.fetchone()

                if sprint is None:
                    return jsonify({
                        "message": "Sprint not found."
                    }), 404

                if not can_access_project(
                    cursor,
                    sprint[0],
                    user_id,
                    role
                ):
                    return jsonify({
                        "message": "You cannot modify this sprint."
                    }), 403

                cursor.execute(
                    """
                    DELETE FROM public.sprint_issues
                    WHERE sprint_id = %s
                      AND issue_id = %s
                    RETURNING issue_id
                    """,
                    (sprint_id, issue_id)
                )

                removed = cursor.fetchone()

                if removed is None:
                    return jsonify({
                        "message": "Issue is not assigned to this sprint."
                    }), 404

                add_issue_activity(
                    cursor,
                    issue_id,
                    user_id,
                    "sprint",
                    f"Removed from {sprint[1]}"
                )

        return jsonify({
            "message": "Issue removed from sprint."
        })

    except psycopg2.Error:
        return safe_db_error("Could not remove issue from sprint.")

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/projects/<int:project_id>/issues", methods=["GET"])
@jwt_required()
def get_project_issues(project_id):
    """Return the issues visible to the current user for one project."""
    user_id = current_user_id()
    role = get_jwt().get("role")
    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT project_id, project_name FROM public.projects WHERE project_id = %s",
                (project_id,),
            )
            project = cursor.fetchone()

            if project is None:
                return jsonify({"message": "Project not found."}), 404

            if role not in ROLES or not can_access_project(
                cursor, project_id, user_id, role
            ):
                return jsonify({
                    "message": "You cannot access this project's issues."
                }), 403

            query = ISSUE_SELECT + " WHERE i.project_id = %s"
            params = [project_id]

            if role == "Developer":
                query += " AND i.assigned_to = %s"
                params.append(user_id)
            elif role == "Tester":
                query += " AND i.reported_by = %s"
                params.append(user_id)

            query += " ORDER BY i.issue_id ASC"
            cursor.execute(query, tuple(params))
            rows = cursor.fetchall()

        issues = [issue_to_dict(row) for row in rows]
        return jsonify({
            "project": {
                "project_id": project[0],
                "project_name": project[1],
            },
            "total_issues": len(issues),
            "issues": issues,
        })

    except psycopg2.Error:
        return safe_db_error("Could not retrieve project issues.")

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/reports/issues", methods=["GET"])
@roles_required("Admin", "Project Manager")
def reports_issue_records():

    role = get_jwt().get("role")
    user_id = current_user_id()

    scope_sql, params = get_scope(role, user_id)

    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            query = ISSUE_SELECT

            
            if scope_sql:
                query += f" WHERE {scope_sql}"

            query += """
                ORDER BY
                    i.updated_at DESC NULLS LAST,
                    i.created_at DESC,
                    i.issue_id DESC
            """

            cursor.execute(query, params)
            rows = cursor.fetchall()

        issues = [
            issue_to_dict(row)
            for row in rows
        ]

        return jsonify({
            "total_issues": len(issues),
            "issues": issues
        })

    except psycopg2.Error:
        return safe_db_error(
            "Could not retrieve issues for the report."
        )

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/reports", methods=["GET"])
@roles_required("Admin", "Project Manager")
def reports_data():

    role = get_jwt().get("role")
    user_id = current_user_id()

    scope_sql, params = get_scope(role, user_id)

    where_clause = (
        f"WHERE {scope_sql}" if scope_sql else ""
    )

    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            # 1. Get issue counts grouped by status.
            cursor.execute(
                f"""
                SELECT
                    ws.state_name,
                    COUNT(i.issue_id)
                FROM public.issues i
                JOIN public.workflow_states ws
                    ON ws.state_id = i.state_id
                JOIN public.projects p
                    ON p.project_id = i.project_id
                {where_clause}
                GROUP BY ws.state_name
                ORDER BY ws.state_name
                """,
                params
            )

            status_counts = cursor.fetchall()

            # 2. Get project-wise issue counts.
            if role == "Admin":

                project_query = """
                    SELECT
                        p.project_name,
                        COUNT(i.issue_id)
                    FROM public.projects p
                    LEFT JOIN public.issues i
                        ON i.project_id = p.project_id
                    GROUP BY
                        p.project_id,
                        p.project_name
                    ORDER BY p.project_name
                """

                project_params = ()

            else:

                project_query = """
                    SELECT
                        p.project_name,
                        COUNT(i.issue_id)
                    FROM public.projects p
                    LEFT JOIN public.issues i
                        ON i.project_id = p.project_id
                    WHERE p.manager_id = %s
                    GROUP BY
                        p.project_id,
                        p.project_name
                    ORDER BY p.project_name
                """

                project_params = (user_id,)

            cursor.execute(
                project_query,
                project_params
            )

            project_counts = cursor.fetchall()

        # 3. Return data in the format expected by workspace.html.
        return jsonify({

            "status_counts": [
                {
                    "status": row[0],
                    "count": row[1]
                }
                for row in status_counts
            ],

            "project_counts": [
                {
                    "project": row[0],
                    "count": row[1]
                }
                for row in project_counts
            ]

        })

    except psycopg2.Error:
        return safe_db_error(
            "Could not load reports."
        )

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/analytics", methods=["GET"])
@jwt_required()
def analytics_data():

    role = get_jwt().get("role")
    user_id = current_user_id()

    if role not in ROLES:
        return jsonify({"message": "Invalid user role."}), 403

    scope_sql, params = get_scope(role, user_id)

    where_clause = (
        f"WHERE {scope_sql}" if scope_sql else ""
    )

    bug_where = (
        f"WHERE {scope_sql} AND i.issue_type = 'Bug'"
        if scope_sql
        else "WHERE i.issue_type = 'Bug'"
    )

    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            cursor.execute(
                f"""
                SELECT
                    ws.state_name,
                    COUNT(i.issue_id)
                FROM public.issues i
                JOIN public.workflow_states ws
                    ON ws.state_id = i.state_id
                {where_clause}
                GROUP BY ws.state_name
                """,
                params
            )

            status_rows = cursor.fetchall()

            status_counts = {
                status: 0 for status in STATUSES
            }

            for row in status_rows:
                status_counts[row[0]] = row[1]

            total_issues = sum(status_counts.values())

            pending_issues = (
                status_counts["Open"]
                + status_counts["In Progress"]
                + status_counts["Testing"]
            )

            cursor.execute(
                f"""
                SELECT
                    COALESCE(
                        NULLIF(BTRIM(i.affected_module), ''),
                        'Unspecified'
                    ),
                    COUNT(*)
                FROM public.issues i
                {bug_where}
                GROUP BY
                    COALESCE(
                        NULLIF(BTRIM(i.affected_module), ''),
                        'Unspecified'
                    )
                ORDER BY COUNT(*) DESC
                """,
                params
            )

            module_rows = cursor.fetchall()

            cursor.execute(
                f"""
                SELECT
                    p.project_id,
                    p.project_name,
                    p.size_kloc,

                    COUNT(i.issue_id) FILTER (
                        WHERE i.issue_type = 'Bug'
                    ),

                    CASE
                        WHEN p.size_kloc > 0
                        THEN ROUND(
                            COUNT(i.issue_id) FILTER (
                                WHERE i.issue_type = 'Bug'
                            )::numeric / p.size_kloc,
                            2
                        )
                        ELSE NULL
                    END

                FROM public.issues i
                JOIN public.projects p
                    ON p.project_id = i.project_id

                {where_clause}

                GROUP BY
                    p.project_id,
                    p.project_name,
                    p.size_kloc

                ORDER BY p.project_name
                """,
                params
            )

            project_rows = cursor.fetchall()

            cursor.execute(
                f"""
                SELECT AVG(
                    EXTRACT(
                        EPOCH FROM (
                            activity.resolved_at - i.created_at
                        )
                    ) / 86400.0
                )

                FROM public.issues i

                JOIN (
                    SELECT
                        issue_id,
                        MIN(created_at) AS resolved_at
                    FROM public.issue_activities
                    WHERE activity_type = 'status'
                      AND description LIKE
                          'Status changed from %% to Resolved'
                    GROUP BY issue_id
                ) activity
                    ON activity.issue_id = i.issue_id

                {where_clause}
                """,
                params
            )

            resolution_row = cursor.fetchone()

            average_resolution_days = resolution_row[0]

        return jsonify({

            "summary": {
                "total_issues": total_issues,
                "open_issues": status_counts["Open"],
                "in_progress_issues": status_counts["In Progress"],
                "testing_issues": status_counts["Testing"],
                "pending_issues": pending_issues,
                "resolved_issues": status_counts["Resolved"],
                "closed_issues": status_counts["Closed"]
            },

            "status_counts": [
                {
                    "status": status,
                    "count": status_counts[status]
                }
                for status in STATUSES
            ],

            "module_defects": [
                {
                    "module": row[0],
                    "defects": row[1]
                }
                for row in module_rows
            ],

            "project_quality": [
                {
                    "project_id": row[0],
                    "project_name": row[1],
                    "size_kloc": (
                        float(row[2])
                        if row[2] is not None else None
                    ),
                    "defects": row[3],
                    "defect_density": (
                        float(row[4])
                        if row[4] is not None else None
                    )
                }
                for row in project_rows
            ],

            "average_resolution_days": (
                round(float(average_resolution_days), 2)
                if average_resolution_days is not None
                else None
            )

        })

    except psycopg2.Error:
        return safe_db_error(
            "Could not calculate project analytics."
        )

    finally:
        if connection is not None:
            connection.close()


@app.route(
    "/api/projects/<int:project_id>/analytics",
    methods=["GET"]
)
@jwt_required()
def project_analytics(project_id):

    role = get_jwt().get("role")
    user_id = current_user_id()

    if role not in ROLES:
        return jsonify({"message": "Invalid user role."}), 403

    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT project_id, project_name, size_kloc
                FROM public.projects
                WHERE project_id = %s
                """,
                (project_id,)
            )

            project = cursor.fetchone()

            if project is None:
                return jsonify({
                    "message": "Project not found."
                }), 404

            if not can_access_project(
                cursor, project_id, user_id, role
            ):
                return jsonify({
                    "message": "You cannot access this project."
                }), 403

            conditions = ["i.project_id = %s"]
            params = [project_id]

            if role == "Developer":
                conditions.append("i.assigned_to = %s")
                params.append(user_id)

            elif role == "Tester":
                conditions.append("i.reported_by = %s")
                params.append(user_id)

            where_clause = " AND ".join(conditions)

            cursor.execute(
                f"""
                SELECT
                    COUNT(*),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'Open'
                    ),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'In Progress'
                    ),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'Testing'
                    ),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'Resolved'
                    ),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'Closed'
                    ),

                    COUNT(*) FILTER (
                        WHERE i.issue_type = 'Bug'
                    )

                FROM public.issues i

                JOIN public.workflow_states ws
                    ON ws.state_id = i.state_id

                WHERE {where_clause}
                """,
                tuple(params)
            )

            counts = cursor.fetchone()

            cursor.execute(
                f"""
                SELECT
                    COALESCE(
                        NULLIF(BTRIM(i.affected_module), ''),
                        'Unspecified'
                    ),
                    COUNT(*)

                FROM public.issues i

                WHERE {where_clause}
                  AND i.issue_type = 'Bug'

                GROUP BY 1
                ORDER BY COUNT(*) DESC
                """,
                tuple(params)
            )

            module_rows = cursor.fetchall()

            cursor.execute(
                f"""
                SELECT AVG(
                    EXTRACT(
                        EPOCH FROM (
                            activity.resolved_at - i.created_at
                        )
                    ) / 86400.0
                )

                FROM public.issues i

                JOIN (
                    SELECT
                        issue_id,
                        MIN(created_at) AS resolved_at

                    FROM public.issue_activities

                    WHERE activity_type = 'status'
                      AND description LIKE %s

                    GROUP BY issue_id

                ) activity
                    ON activity.issue_id = i.issue_id

                WHERE {where_clause}
                """,
                tuple(
                    ["Status changed from % to Resolved"]
                    + params
                )
            )

            resolution = cursor.fetchone()[0]

        size_kloc = (
            float(project[2])
            if project[2] is not None
            else None
        )

        defect_density = (
            round(counts[6] / size_kloc, 2)
            if size_kloc is not None and size_kloc > 0
            else None
        )

        pending = counts[1] + counts[2] + counts[3]

        return jsonify({

            "project": {
                "project_id": project[0],
                "project_name": project[1]
            },

            "summary": {
                "total_issues": counts[0],
                "open_issues": counts[1],
                "in_progress_issues": counts[2],
                "testing_issues": counts[3],
                "resolved_issues": counts[4],
                "closed_issues": counts[5],
                "pending_issues": pending,
                "defect_count": counts[6]
            },

            "quality_metrics": {
                "size_kloc": size_kloc,
                "defect_density": defect_density,
                "average_resolution_days": (
                    round(float(resolution), 2)
                    if resolution is not None
                    else None
                )
            },

            "module_defects": [
                {
                    "module": row[0],
                    "defects": row[1]
                }
                for row in module_rows
            ]

        })

    except psycopg2.Error:
        app.logger.exception(
            "Project analytics could not be calculated."
        )
        return safe_db_error(
            "Could not calculate project analytics."
        )

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/analytics/dashboard", methods=["GET"])
@jwt_required()
def analytics_dashboard_data():

    role = get_jwt().get("role")
    user_id = current_user_id()

    if role not in ROLES:
        return jsonify({"message": "Invalid user role."}), 403

    try:
        months = int(request.args.get("months", 5))
    except (ValueError, TypeError):
        return jsonify({"message": "Invalid months value."}), 400

    if months < 1 or months > 24:
        return jsonify({
            "message": "Months must be between 1 and 24."
        }), 400

    project_value = request.args.get("project_id", "").strip()

    if project_value:
        try:
            project_id = int(project_value)
            if project_id <= 0:
                raise ValueError
        except (ValueError, TypeError):
            return jsonify({"message": "Invalid project ID."}), 400
    else:
        project_id = None

    scope_sql, scope_params = get_scope(role, user_id)

    issue_conditions = []

    if scope_sql:
        issue_conditions.append(scope_sql)

    if project_id is not None:
        issue_conditions.append("i.project_id = %s")

    where_clause = (
        "WHERE " + " AND ".join(issue_conditions)
        if issue_conditions else ""
    )

    issue_params = list(scope_params)

    if project_id is not None:
        issue_params.append(project_id)

    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT full_name
                FROM public.users
                WHERE user_id = %s
                """,
                (user_id,)
            )

            user = cursor.fetchone()

            if user is None:
                return jsonify({"message": "User not found."}), 404

            selected_project = None

            if project_id is not None:

                cursor.execute(
                    """
                    SELECT project_id, project_name
                    FROM public.projects
                    WHERE project_id = %s
                    """,
                    (project_id,)
                )

                project = cursor.fetchone()

                if project is None:
                    return jsonify({
                        "message": "Project not found."
                    }), 404

                if not can_access_project(
                    cursor, project_id, user_id, role
                ):
                    return jsonify({
                        "message": "You cannot access this project."
                    }), 403

                selected_project = {
                    "project_id": project[0],
                    "project_name": project[1]
                }

            if role == "Admin":

                project_query = """
                    SELECT project_id, project_name
                    FROM public.projects
                    ORDER BY project_name
                """
                project_params = ()

            elif role == "Project Manager":

                project_query = """
                    SELECT project_id, project_name
                    FROM public.projects
                    WHERE manager_id = %s
                    ORDER BY project_name
                """
                project_params = (user_id,)

            elif role == "Developer":

                project_query = """
                    SELECT DISTINCT p.project_id, p.project_name
                    FROM public.projects p
                    JOIN public.issues i
                        ON i.project_id = p.project_id
                    WHERE i.assigned_to = %s
                    ORDER BY p.project_name
                """
                project_params = (user_id,)

            else:

                project_query = """
                    SELECT DISTINCT p.project_id, p.project_name
                    FROM public.projects p
                    JOIN public.issues i
                        ON i.project_id = p.project_id
                    WHERE i.reported_by = %s
                    ORDER BY p.project_name
                """
                project_params = (user_id,)

            cursor.execute(project_query, project_params)
            available_projects = [
                {
                    "project_id": row[0],
                    "project_name": row[1]
                }
                for row in cursor.fetchall()
            ]

            cursor.execute(
                f"""
                SELECT
                    COUNT(*),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'Open'
                    ),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'In Progress'
                    ),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'Testing'
                    ),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'Resolved'
                    ),

                    COUNT(*) FILTER (
                        WHERE ws.state_name = 'Closed'
                    )

                FROM public.issues i

                JOIN public.workflow_states ws
                    ON ws.state_id = i.state_id

                {where_clause}
                """,
                tuple(issue_params)
            )

            counts = cursor.fetchone()

            total_issues = counts[0]
            open_issues = counts[1]
            in_progress_issues = counts[2]
            testing_issues = counts[3]
            resolved_issues = counts[4]
            closed_issues = counts[5]

            pending_issues = (
                open_issues + in_progress_issues + testing_issues
            )

            resolution_rate = (
                round(
                    ((resolved_issues + closed_issues)
                     / total_issues) * 100,
                    2
                )
                if total_issues else 0
            )

            cursor.execute(
                f"""
                SELECT
                    COALESCE(i.severity, 'Unknown'),
                    COUNT(*)

                FROM public.issues i

                {where_clause}

                GROUP BY i.severity

                ORDER BY
                    CASE COALESCE(i.severity, 'Unknown')
                        WHEN 'Critical' THEN 1
                        WHEN 'High' THEN 2
                        WHEN 'Medium' THEN 3
                        WHEN 'Low' THEN 4
                        ELSE 5
                    END
                """,
                tuple(issue_params)
            )

            severity_counts = [
                {
                    "severity": row[0],
                    "count": row[1]
                }
                for row in cursor.fetchall()
            ]

            cursor.execute(
                f"""
                SELECT
                    COALESCE(
                        NULLIF(BTRIM(i.affected_module), ''),
                        'Unspecified'
                    ),
                    COUNT(*)

                FROM public.issues i

                {where_clause}

                {"AND" if where_clause else "WHERE"}
                    i.issue_type = 'Bug'

                GROUP BY 1

                ORDER BY COUNT(*) DESC
                """,
                tuple(issue_params)
            )

            module_defects = [
                {
                    "module": row[0],
                    "defects": row[1]
                }
                for row in cursor.fetchall()
            ]

            cursor.execute(
                f"""
                WITH bounds AS (

                    SELECT
                        date_trunc('month', CURRENT_DATE)
                            - ((%s - 1) * INTERVAL '1 month')
                            AS start_month,

                        date_trunc('month', CURRENT_DATE)
                            + INTERVAL '1 month'
                            AS end_month
                ),

                months AS (

                    SELECT generate_series(
                        b.start_month,
                        b.end_month - INTERVAL '1 month',
                        INTERVAL '1 month'
                    ) AS month

                    FROM bounds b
                ),

                reported AS (

                    SELECT
                        date_trunc(
                            'month', i.created_at
                        ) AS month,

                        COUNT(*)::int AS reported

                    FROM public.issues i

                    CROSS JOIN bounds b

                    WHERE i.issue_type = 'Bug'

                      AND i.created_at >= b.start_month
                      AND i.created_at < b.end_month

                      {"AND " + " AND ".join(issue_conditions)
                       if issue_conditions else ""}

                    GROUP BY 1
                ),

                resolved_events AS (

                    SELECT
                        issue_id,
                        MIN(created_at) AS resolved_at

                    FROM public.issue_activities

                    WHERE activity_type = 'status'
                      AND description LIKE %s

                    GROUP BY issue_id
                ),

                resolved AS (

                    SELECT
                        date_trunc(
                            'month', a.resolved_at
                        ) AS month,

                        COUNT(DISTINCT i.issue_id)::int AS resolved

                    FROM public.issues i

                    JOIN resolved_events a
                        ON a.issue_id = i.issue_id

                    CROSS JOIN bounds b

                    WHERE i.issue_type = 'Bug'

                      AND a.resolved_at >= b.start_month
                      AND a.resolved_at < b.end_month

                      {"AND " + " AND ".join(issue_conditions)
                       if issue_conditions else ""}

                    GROUP BY 1
                )

                SELECT
                    TO_CHAR(m.month, 'YYYY-MM'),
                    COALESCE(r.reported, 0),
                    COALESCE(rs.resolved, 0)

                FROM months m

                LEFT JOIN reported r
                    ON r.month = m.month

                LEFT JOIN resolved rs
                    ON rs.month = m.month

                ORDER BY m.month
                """,
                tuple(
                    [months]
                    + issue_params
                    + ["Status changed from % to Resolved"]
                    + issue_params
                )
            )

            monthly_trend = [
                {
                    "month": row[0],
                    "reported": row[1],
                    "resolved": row[2]
                }
                for row in cursor.fetchall()
            ]

            join_conditions = []

            if scope_sql:
                join_conditions.append(scope_sql)

            if project_id is not None:
                join_conditions.append("i.project_id = %s")

            join_extra = (
                " AND " + " AND ".join(join_conditions)
                if join_conditions else ""
            )

            join_params = list(scope_params)

            if project_id is not None:
                join_params.append(project_id)

            project_conditions = []
            project_filter_params = []

            if role == "Project Manager":
                project_conditions.append("p.manager_id = %s")
                project_filter_params.append(user_id)

            elif role == "Developer":
                project_conditions.append(
                    """
                    EXISTS (
                        SELECT 1
                        FROM public.issues visible
                        WHERE visible.project_id = p.project_id
                          AND visible.assigned_to = %s
                    )
                    """
                )
                project_filter_params.append(user_id)

            elif role == "Tester":
                project_conditions.append(
                    """
                    EXISTS (
                        SELECT 1
                        FROM public.issues visible
                        WHERE visible.project_id = p.project_id
                          AND visible.reported_by = %s
                    )
                    """
                )
                project_filter_params.append(user_id)

            if project_id is not None:
                project_conditions.append("p.project_id = %s")
                project_filter_params.append(project_id)

            project_where = (
                "WHERE " + " AND ".join(project_conditions)
                if project_conditions else ""
            )

            cursor.execute(
                f"""
                SELECT
                    p.project_id,
                    p.project_name,
                    p.size_kloc,

                    COUNT(i.issue_id) FILTER (
                        WHERE i.issue_type = 'Bug'
                    )

                FROM public.projects p

                LEFT JOIN public.issues i
                    ON i.project_id = p.project_id
                    {join_extra}

                {project_where}

                GROUP BY
                    p.project_id,
                    p.project_name,
                    p.size_kloc

                ORDER BY p.project_name
                """,
                tuple(join_params + project_filter_params)
            )

            quality_rows = cursor.fetchall()

            project_quality = []

            measured_bug_total = 0
            measured_kloc_total = 0.0

            for row in quality_rows:

                size = (
                    float(row[2])
                    if row[2] is not None else None
                )

                defects = row[3]

                density = (
                    round(defects / size, 2)
                    if size is not None and size > 0
                    else None
                )

                if size is not None and size > 0:
                    measured_bug_total += defects
                    measured_kloc_total += size

                project_quality.append({
                    "project_id": row[0],
                    "project_name": row[1],
                    "size_kloc": size,
                    "defects": defects,
                    "defect_density": density
                })

            overall_defect_density = (
                round(
                    measured_bug_total / measured_kloc_total,
                    2
                )
                if measured_kloc_total > 0
                else None
            )

            # 9. Average resolution time
            cursor.execute(
                f"""
                SELECT AVG(
                    EXTRACT(
                        EPOCH FROM (
                            a.resolved_at - i.created_at
                        )
                    ) / 86400.0
                )

                FROM public.issues i

                JOIN (
                    SELECT
                        issue_id,
                        MIN(created_at) AS resolved_at

                    FROM public.issue_activities

                    WHERE activity_type = 'status'
                      AND description LIKE %s

                    GROUP BY issue_id

                ) a ON a.issue_id = i.issue_id

                {where_clause}
                """,
                tuple(
                    ["Status changed from % to Resolved"]
                    + issue_params
                )
            )

            average_resolution = cursor.fetchone()[0]

            cursor.execute(
                f"""
                SELECT
                    a.activity_id,
                    a.activity_type,
                    a.description,
                    a.created_at,
                    COALESCE(u.full_name, 'Former user'),
                    i.issue_id,
                    i.title,
                    i.severity

                FROM public.issue_activities a

                JOIN public.issues i
                    ON i.issue_id = a.issue_id

                LEFT JOIN public.users u
                    ON u.user_id = a.actor_id

                {where_clause}

                ORDER BY
                    a.created_at DESC,
                    a.activity_id DESC

                LIMIT 6
                """,
                tuple(issue_params)
            )

            activity_rows = cursor.fetchall()


        trend_direction = "insufficient_data"

        if len(monthly_trend) >= 2:

            latest = monthly_trend[-1]["reported"]
            previous = monthly_trend[-2]["reported"]

            if latest > previous:
                trend_direction = "increasing"
            elif latest < previous:
                trend_direction = "decreasing"
            else:
                trend_direction = "unchanged"

        return jsonify({

            "current_user": {
                "name": user[0],
                "role": role
            },

            "available_projects": available_projects,

            "selected_project": selected_project,

            "summary": {
                "total_issues": total_issues,
                "open_issues": open_issues,
                "in_progress_issues": in_progress_issues,
                "testing_issues": testing_issues,
                "resolved_issues": resolved_issues,
                "closed_issues": closed_issues,
                "pending_issues": pending_issues
            },

            "status_counts": [
                {"status": "Open", "count": open_issues},
                {"status": "In Progress", "count": in_progress_issues},
                {"status": "Testing", "count": testing_issues},
                {"status": "Resolved", "count": resolved_issues},
                {"status": "Closed", "count": closed_issues}
            ],

            "severity_counts": severity_counts,

            "monthly_trend": monthly_trend,

            "module_defects": module_defects,

            "project_quality": project_quality,

            "quality_metrics": {
                "average_resolution_days": (
                    round(float(average_resolution), 2)
                    if average_resolution is not None
                    else None
                ),
                "resolution_rate": resolution_rate,
                "defect_density": overall_defect_density
            },

            
            "trend_direction": trend_direction,

            "recent_activity": [
                {
                    "activity_id": row[0],
                    "activity_type": row[1],
                    "description": row[2],
                    "created_at": (
                        row[3].isoformat()
                        if row[3] else None
                    ),
                    "actor_name": row[4],
                    "issue_id": row[5],
                    "issue_code": f"BUG{row[5]:03d}",
                    "issue_title": row[6],
                    "severity": row[7]
                }
                for row in activity_rows
            ]


        })

    except psycopg2.Error:
        app.logger.exception(
            "Analytics dashboard data could not be loaded."
        )
        return safe_db_error(
            "Could not load analytics dashboard."
        )

    finally:
        if connection is not None:
            connection.close()

@app.route("/api/database-overview")
@role_required("Admin")
def database_overview():
    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT user_id, full_name, email, role, created_at
                FROM public.users ORDER BY user_id
            """)
            users = cursor.fetchall()

            cursor.execute("""
                SELECT p.project_id, p.project_name, p.description,
                       COALESCE(u.full_name, 'Unassigned'), p.created_at
                FROM public.projects p
                LEFT JOIN public.users u ON u.user_id = p.manager_id
                ORDER BY p.project_id
            """)
            projects = cursor.fetchall()

            cursor.execute(ISSUE_SELECT + " ORDER BY i.issue_id")
            issue_rows = cursor.fetchall()

            cursor.execute("""
                SELECT state_id, state_name
                FROM public.workflow_states ORDER BY state_id
            """)
            states = cursor.fetchall()

        return jsonify({
            "counts": {
                "users": len(users),
                "projects": len(projects),
                "issues": len(issue_rows),
                "workflow_states": len(states),
            },
            "users": [
                {
                    "user_id": r[0], "full_name": r[1], "email": r[2],
                    "role": r[3], "created_at": r[4].isoformat() if r[4] else None
                } for r in users
            ],
            "projects": [
                {
                    "project_id": r[0], "project_name": r[1],
                    "description": r[2] or "", "manager": r[3],
                    "created_at": r[4].isoformat() if r[4] else None
                } for r in projects
            ],
            "issues": [issue_to_dict(r) for r in issue_rows],
            "workflow_states": [
                {"state_id": r[0], "state_name": r[1]} for r in states
            ],
        })
    except psycopg2.Error:
        return safe_db_error("Could not load the database overview.")
    finally:
        if connection is not None:
            connection.close()



@app.route(
    "/api/projects/<int:project_id>/github",
    methods=["GET", "PUT"]
)
@jwt_required()
def project_github_repository(project_id):

    user_id = current_user_id()
    role = get_jwt().get("role")

    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:

                if not can_access_project(
                    cursor, project_id, user_id, role
                ):
                    return jsonify({
                        "message": "You cannot access this project."
                    }), 403

                if request.method == "GET":

                    cursor.execute(
                        """
                        SELECT
                            repository_owner,
                            repository_name,
                            repository_url,
                            default_branch,
                            connected_at
                        FROM public.project_github_repositories
                        WHERE project_id = %s
                        """,
                        (project_id,)
                    )

                    repo = cursor.fetchone()

                    if repo is None:
                        return jsonify({
                            "connected": False,
                            "message": "No GitHub repository connected."
                        })

                    return jsonify({
                        "connected": True,
                        "repository": {
                            "owner": repo[0],
                            "name": repo[1],
                            "url": repo[2],
                            "default_branch": repo[3],
                            "connected_at": (
                                repo[4].isoformat()
                                if repo[4] else None
                            )
                        }
                    })

                if role not in ("Admin", "Project Manager"):
                    return jsonify({
                        "message": "Only Admin or Project Manager can connect a repository."
                    }), 403

                data = request.get_json(silent=True) or {}

                repository_url = str(
                    data.get("repository_url", "")
                ).strip()

                parsed = urlparse(repository_url)

                if (
                    parsed.scheme != "https"
                    or parsed.hostname not in (
                        "github.com", "www.github.com"
                    )
                ):
                    return jsonify({
                        "message": "Enter a valid HTTPS GitHub repository URL."
                    }), 400

                parts = parsed.path.strip("/").split("/")

                if parts and parts[-1].endswith(".git"):
                    parts[-1] = parts[-1][:-4]

                if (
                    len(parts) != 2
                    or not all(
                        re.fullmatch(
                            r"[A-Za-z0-9_.-]+", part
                        )
                        for part in parts
                    )
                    or parsed.query
                    or parsed.fragment
                ):
                    return jsonify({
                        "message": "Use https://github.com/OWNER/REPOSITORY"
                    }), 400

                owner, repo_name = parts

                api_url = (
                    f"https://api.github.com/repos/"
                    f"{owner}/{repo_name}"
                )

                try:
                    github_repo = github_api_get(api_url)

                except ValueError as error:
                    return jsonify({
                        "message": str(error)
                    }), 404

                except RuntimeError as error:
                    return jsonify({
                        "message": str(error)
                    }), 502

                canonical_url = github_repo["html_url"]
                default_branch = github_repo.get("default_branch")

                cursor.execute(
                    """
                    INSERT INTO public.project_github_repositories (
                        project_id,
                        repository_owner,
                        repository_name,
                        repository_url,
                        default_branch,
                        connected_by
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)

                    ON CONFLICT (project_id)
                    DO UPDATE SET
                        repository_owner = EXCLUDED.repository_owner,
                        repository_name = EXCLUDED.repository_name,
                        repository_url = EXCLUDED.repository_url,
                        default_branch = EXCLUDED.default_branch,
                        connected_by = EXCLUDED.connected_by,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (
                        project_id,
                        owner,
                        repo_name,
                        canonical_url,
                        default_branch,
                        user_id
                    )
                )

        return jsonify({
            "message": "GitHub repository connected successfully.",
            "project_id": project_id,
            "repository": {
                "owner": owner,
                "name": repo_name,
                "url": canonical_url,
                "default_branch": default_branch
            }
        }), 200

    except psycopg2.Error:
        return safe_db_error(
            "Could not connect the GitHub repository."
        )

    finally:
        if connection is not None:
            connection.close()


@app.route(
    "/api/projects/<int:project_id>/github/sync",
    methods=["POST"]
)
@jwt_required()
def sync_github_commits(project_id):

    user_id = current_user_id()
    role = get_jwt().get("role")

    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:

                if not can_access_project(
                    cursor, project_id, user_id, role
                ):
                    return jsonify({
                        "message": "You cannot access this project."
                    }), 403

                cursor.execute(
                    """
                    SELECT repository_owner, repository_name
                    FROM public.project_github_repositories
                    WHERE project_id = %s
                    """,
                    (project_id,)
                )

                repo = cursor.fetchone()

                if repo is None:
                    return jsonify({
                        "message": "Connect a GitHub repository first."
                    }), 404

                owner, repo_name = repo

                api_url = (
                    f"https://api.github.com/repos/"
                    f"{owner}/{repo_name}/commits?per_page=30"
                )

                commits = github_api_get(api_url)

                if not isinstance(commits, list):
                    return jsonify({
                        "message": "Unexpected GitHub commit response."
                    }), 502

                links_created = 0
                linked_issues = set()

                for item in commits:

                    commit_data = item.get("commit") or {}

                    sha = item.get("sha", "")
                    message = commit_data.get("message", "").strip()
                    commit_url = item.get("html_url", "")

                    if not sha or not message or not commit_url:
                        continue

                    author_data = commit_data.get("author") or {}
                    committer_data = commit_data.get("committer") or {}

                    github_author = item.get("author") or {}

                    author_name = (
                        github_author.get("login")
                        or author_data.get("name")
                        or "Unknown author"
                    )

                    committed_at = (
                        committer_data.get("date")
                        or author_data.get("date")
                    )

                    referenced_ids = {
                        int(value)
                        for value in re.findall(
                            r"\bBUG0*(\d+)\b",
                            message,
                            flags=re.IGNORECASE
                        )
                    }

                    for issue_id in referenced_ids:

                        if issue_id <= 0:
                            continue

                        cursor.execute(
                            """
                            SELECT issue_id
                            FROM public.issues
                            WHERE issue_id = %s
                              AND project_id = %s
                            """,
                            (issue_id, project_id)
                        )

                        if cursor.fetchone() is None:
                            continue

                        cursor.execute(
                            """
                            INSERT INTO public.issue_github_commits (
                                issue_id,
                                project_id,
                                commit_sha,
                                commit_message,
                                author_name,
                                commit_url,
                                committed_at,
                                linked_by
                            )
                            VALUES (
                                %s, %s, %s, %s, %s, %s,
                                %s::timestamptz, %s
                            )
                            ON CONFLICT (issue_id, commit_sha)
                            DO NOTHING
                            RETURNING commit_id
                            """,
                            (
                                issue_id,
                                project_id,
                                sha,
                                message,
                                author_name,
                                commit_url,
                                committed_at,
                                user_id
                            )
                        )

                        inserted = cursor.fetchone()

                        if inserted:

                            links_created += 1
                            linked_issues.add(issue_id)

                            add_issue_activity(
                                cursor,
                                issue_id,
                                user_id,
                                "github",
                                (
                                    f"GitHub commit {sha[:7]} linked: "
                                    f"{message[:180]}"
                                )
                            )

        return jsonify({
            "message": "GitHub commit synchronization completed.",
            "project_id": project_id,
            "commits_checked": len(commits),
            "new_links_created": links_created,
            "linked_issues": sorted(linked_issues)
        }), 200

    except ValueError as error:
        return jsonify({"message": str(error)}), 404

    except RuntimeError as error:
        return jsonify({"message": str(error)}), 502

    except psycopg2.Error:
        return safe_db_error(
            "Could not synchronize GitHub commits."
        )

    finally:
        if connection is not None:
            connection.close()


@app.route(
    "/api/issues/<int:issue_id>/github-commits",
    methods=["GET"]
)
@jwt_required()
def get_issue_github_commits(issue_id):

    user_id = current_user_id()
    role = get_jwt().get("role")

    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            permitted, issue_ref = can_access_issue(
                cursor, issue_id, user_id, role
            )

            if issue_ref is None:
                return jsonify({
                    "message": "Issue not found."
                }), 404

            if not permitted:
                return jsonify({
                    "message": "You cannot access this issue."
                }), 403

            project_id = issue_ref[0]

            cursor.execute(
                """
                SELECT repository_url
                FROM public.project_github_repositories
                WHERE project_id = %s
                """,
                (project_id,)
            )

            repo = cursor.fetchone()

            cursor.execute(
                """
                SELECT
                    commit_sha,
                    commit_message,
                    author_name,
                    commit_url,
                    committed_at,
                    linked_at
                FROM public.issue_github_commits
                WHERE issue_id = %s
                ORDER BY committed_at DESC NULLS LAST,
                         linked_at DESC
                """,
                (issue_id,)
            )

            rows = cursor.fetchall()

        return jsonify({
            "issue_id": issue_id,
            "repository_url": repo[0] if repo else None,
            "commits": [
                {
                    "commit_sha": row[0],
                    "short_sha": row[0][:7],
                    "commit_message": row[1],
                    "author_name": row[2],
                    "commit_url": row[3],
                    "committed_at": (
                        row[4].isoformat() if row[4] else None
                    ),
                    "linked_at": (
                        row[5].isoformat() if row[5] else None
                    )
                }
                for row in rows
            ]
        })

    except psycopg2.Error:
        return safe_db_error(
            "Could not retrieve GitHub commit references."
        )

    finally:
        if connection is not None:
            connection.close()


@app.route(
    "/api/projects/<int:project_id>/github/actions",
    methods=["GET"]
)
@jwt_required()
def get_github_actions(project_id):

    user_id = current_user_id()
    role = get_jwt().get("role")
    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:

            if not can_access_project(
                cursor, project_id, user_id, role
            ):
                return jsonify({
                    "message": "You cannot access this project."
                }), 403

            cursor.execute(
                """
                SELECT repository_owner, repository_name,
                       repository_url, default_branch
                FROM public.project_github_repositories
                WHERE project_id = %s
                """,
                (project_id,)
            )

            repo = cursor.fetchone()

            if repo is None:
                return jsonify({
                    "message": "Connect a GitHub repository first."
                }), 404

        owner, name, repo_url, branch = repo

        base_url = (
            f"https://api.github.com/repos/{owner}/{name}"
        )

        runs_data = github_api_get(
            f"{base_url}/actions/runs?per_page=30"
        )

        runs = [
            run for run in runs_data.get("workflow_runs", [])
            if run.get("name") == "BugFlow CI"
            and run.get("head_branch") == branch
        ]

        runs = runs[:10]
        latest_jobs = []
        latest_commit_message = ""

        if runs:
            latest_run = runs[0]

            jobs_data = github_api_get(
                f"{base_url}/actions/runs/"
                f"{latest_run['id']}/jobs"
            )

            latest_jobs = [
                {
                    "name": job.get("name"),
                    "status": job.get("status"),
                    "conclusion": job.get("conclusion"),
                    "steps": job.get("steps", [])
                }
                for job in jobs_data.get("jobs", [])
            ]

            commit_data = github_api_get(
                f"{base_url}/commits/{latest_run['head_sha']}"
            )

            latest_commit_message = (
                commit_data.get("commit", {})
                .get("message", "")
            )

        return jsonify({
            "connected": True,
            "repository": {
                "owner": owner,
                "name": name,
                "url": repo_url,
                "default_branch": branch
            },
            "workflow_runs": runs,
            "latest_jobs": latest_jobs,
            "latest_commit_message": latest_commit_message
        })

    except (ValueError, RuntimeError) as error:
        return jsonify({"message": str(error)}), 502

    except psycopg2.Error:
        return safe_db_error(
            "Could not retrieve GitHub Actions information."
        )

    finally:
        if connection is not None:
            connection.close()


@app.route(
    "/api/projects/<int:project_id>/github/actions/sync",
    methods=["POST"]
)
@jwt_required()
def sync_github_actions_result(project_id):

    user_id = current_user_id()
    role = get_jwt().get("role")
    data = request.get_json(silent=True) or {}

    try:
        run_id = int(data.get("run_id"))
        if run_id <= 0:
            raise ValueError
    except (ValueError, TypeError):
        return jsonify({"message": "Invalid workflow run ID."}), 400

    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:

                if not can_access_project(
                    cursor, project_id, user_id, role
                ):
                    return jsonify({
                        "message": "You cannot access this project."
                    }), 403

                cursor.execute(
                    """
                    SELECT repository_owner, repository_name,
                           default_branch
                    FROM public.project_github_repositories
                    WHERE project_id = %s
                    """,
                    (project_id,)
                )

                repo = cursor.fetchone()

                if repo is None:
                    return jsonify({
                        "message": "Connect a GitHub repository first."
                    }), 404

                owner, name, branch = repo

                base_url = (
                    f"https://api.github.com/repos/{owner}/{name}"
                )

                run = github_api_get(
                    f"{base_url}/actions/runs/{run_id}"
                )

                if (
                    run.get("name") != "BugFlow CI"
                    or run.get("head_branch") != branch
                ):
                    return jsonify({
                        "message": "This is not a BugFlow CI run on the default branch."
                    }), 400

                if (
                    run.get("status") != "completed"
                    or run.get("conclusion") not in ("success", "failure")
                ):
                    return jsonify({
                        "message": "The workflow has not completed successfully or with failure."
                    }), 409

                commit = github_api_get(
                    f"{base_url}/commits/{run['head_sha']}"
                )

                message = (
                    commit.get("commit", {}).get("message", "")
                )

                issue_ids = {
                    int(value)
                    for value in re.findall(
                        r"\bBUG0*(\d+)\b",
                        message,
                        flags=re.IGNORECASE
                    )
                    if int(value) > 0
                }

                if not issue_ids:
                    return jsonify({
                        "message": "No BUG issue reference was found in the commit message."
                    }), 200

                conclusion = run["conclusion"]
                marker = f"[github-run:{run_id}]"

                updated = []
                unchanged = []
                already_processed = []

                for issue_id in issue_ids:

                    cursor.execute(
                        """
                        SELECT i.issue_id, ws.state_name
                        FROM public.issues i
                        JOIN public.workflow_states ws
                          ON ws.state_id = i.state_id
                        WHERE i.issue_id = %s
                          AND i.project_id = %s
                        """,
                        (issue_id, project_id)
                    )

                    issue = cursor.fetchone()

                    if issue is None:
                        continue

                    cursor.execute(
                        """
                        SELECT 1
                        FROM public.issue_activities
                        WHERE issue_id = %s
                          AND description LIKE %s
                        LIMIT 1
                        """,
                        (issue_id, f"%{marker}%")
                    )

                    if cursor.fetchone():
                        already_processed.append(issue_id)
                        continue

                    old_status = issue[1]
                    new_status = old_status

                    if (
                        conclusion == "success"
                        and old_status == "In Progress"
                    ):
                        cursor.execute(
                            """
                            SELECT state_id
                            FROM public.workflow_states
                            WHERE state_name = 'Testing'
                            """
                        )

                        testing_state = cursor.fetchone()

                        if testing_state is None:
                            return jsonify({
                                "message": "Testing workflow state is missing."
                            }), 500

                        cursor.execute(
                            """
                            UPDATE public.issues
                            SET state_id = %s,
                                updated_at = CURRENT_TIMESTAMP
                            WHERE issue_id = %s
                            """,
                            (testing_state[0], issue_id)
                        )

                        new_status = "Testing"
                        updated.append(issue_id)

                    else:
                        unchanged.append(issue_id)

                    description = (
                        f"{marker} GitHub Actions run "
                        f"#{run.get('run_number')} concluded "
                        f"{conclusion}. Issue status: "
                        f"{old_status} -> {new_status}."
                    )

                    add_issue_activity(
                        cursor,
                        issue_id,
                        user_id,
                        "ci_cd",
                        description
                    )

        return jsonify({
            "message": "CI/CD result synchronization completed.",
            "run_id": run_id,
            "conclusion": conclusion,
            "updated_issues": updated,
            "unchanged_issues": unchanged,
            "already_processed": already_processed
        })

    except (ValueError, RuntimeError) as error:
        return jsonify({"message": str(error)}), 502

    except psycopg2.Error:
        return safe_db_error(
            "Could not synchronize the CI/CD result."
        )

    finally:
        if connection is not None:
            connection.close()

if __name__ == "__main__":
    app.run(debug=True)
