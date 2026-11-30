import os

import psycopg2
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()

DEMO_PASSWORD = "BugFlow@123"

DEMO_USERS = [
    ("Rahul", "rahul@gmail.com", "Admin"),
    ("Joseph", "joseph@gmail.com", "Project Manager"),
    ("Tanishka", "tanishka@gmail.com", "Project Manager"),
    ("Charan", "charan@gmail.com", "Developer"),
    ("Ravi Kumar", "ravi@gmail.com", "Developer"),
    ("Teja", "teja@gmail.com", "Developer"),
    ("Mathew", "mathew@gmail.com", "Developer"),
    ("Harsha", "harsha@gmail.com", "Tester"),
    ("Pavan", "pavan@gmail.com", "Tester"),
    ("Navya", "navya@gmail.com", "Tester"),
]

LEGACY_EMAIL_MAP = [
    ("bugflow.admin@example.com", "rahul@gmail.com"),
    ("bugflow.manager@example.com", "joseph@gmail.com"),
    ("manager2@bugflow.local", "tanishka@gmail.com"),
    ("tanishka@bugflow.local", "tanishka@gmail.com"),
    ("charan@bugflow.local", "charan@gmail.com"),
    ("ravikumar@example.com", "ravi@gmail.com"),
    ("teja@bugflow.local", "teja@gmail.com"),
    ("bugflow.developer@example.com", "teja@gmail.com"),
    ("developer2@bugflow.local", "mathew@gmail.com"),
    ("mathew@bugflow.local", "mathew@gmail.com"),
    ("bugflow.tester@example.com", "harsha@gmail.com"),
    ("harsha@bugflow.local", "harsha@gmail.com"),
    ("tester2@bugflow.local", "pavan@gmail.com"),
    ("pavan@bugflow.local", "pavan@gmail.com"),
    ("tester3@bugflow.local", "navya@gmail.com"),
    ("navya@bugflow.local", "navya@gmail.com"),
]

PROJECTS = [
    (
        "Online Shopping Application",
        "Products, cart, checkout and payment management.",
    ),
    (
        "Hospital Management System",
        "Patient records, appointments and hospital workflows.",
    ),
    (
        "Student Portal",
        "Student profiles, attendance, courses and results.",
    ),
    (
        "Food Delivery Platform",
        "Restaurants, orders, delivery and payment workflows.",
    ),
    (
        "BugFlow Internal Portal",
        "Software issue tracking and team collaboration.",
    ),
]

ISSUE_CATALOG = [
    ("Login button not responding", "Login does not submit valid credentials."),
    ("Payment button not working", "Checkout stops when payment is submitted."),
    ("Product image overlaps price", "Product image overlaps the displayed price."),
    ("Checkout layout breaks on mobile", "Checkout fields overflow on narrow screens."),
    ("Cart total is incorrect", "The cart total differs from the item prices."),
    ("Password reset email not sent", "The reset email does not arrive."),
    ("Search returns no results", "A matching product is missing from search results."),
    ("Product filter not applying", "Selected filters do not update the product list."),
    ("Profile changes not saved", "Updated profile details disappear after refresh."),
    ("Dashboard cards misaligned", "Summary cards are not aligned correctly."),
    ("Registration rejects valid email", "A valid email address is incorrectly rejected."),
    ("Order confirmation missing", "A completed order has no confirmation message."),
    ("Payment stays pending", "Payment status does not refresh after confirmation."),
    ("Mobile menu does not open", "The navigation menu fails on mobile screens."),
    ("Duplicate orders are created", "One submission creates multiple orders."),
    ("Incorrect error message shown", "The form displays an unrelated error message."),
    ("Page load is too slow", "The page takes too long to load."),
    ("Session expires too early", "The active session ends earlier than expected."),
    ("Report download fails", "The report cannot be downloaded."),
    ("Project list does not refresh", "A newly added project is missing from the list."),
    ("User role is not displayed", "The account role is missing from the profile."),
    ("Notification count is incorrect", "The notification badge shows the wrong count."),
    ("Image upload fails", "A supported image cannot be uploaded."),
    ("Form validation is missing", "Required fields accept empty values."),
    ("Status update is not saved", "The selected issue status does not persist."),
    ("Developer assignment not applied", "The selected developer is not assigned."),
    ("Issue count differs from list", "Dashboard and issue-list counts do not match."),
    ("Date format is incorrect", "The displayed date uses an unexpected format."),
    ("Help link is broken", "The help link opens an unavailable page."),
    ("Settings cannot be saved", "Changes to settings are not persisted."),
    ("Comment text disappears", "Entered comment text is lost before submission."),
    ("Button stays disabled", "The button remains disabled after correction."),
    ("Content overflows on mobile", "Page content extends beyond the viewport."),
    ("Search shows stale results", "The results do not reflect the current search."),
    ("Unauthorized page is accessible", "A restricted page opens without the right role."),
    ("Duplicate project name accepted", "A repeated project name is accepted."),
    ("Assigned issue is missing", "An assigned issue is absent from My Issues."),
    ("Closed issue reopens unexpectedly", "A closed issue changes status unexpectedly."),
    ("Severity badge is not visible", "The issue severity badge is missing."),
    ("Priority filter returns wrong results", "The filter includes incorrect priorities."),
    ("Avatar fails to load", "The account avatar does not display."),
    ("Report totals are incorrect", "Report totals do not match the underlying records."),
    ("Project description not saved", "The updated description is lost after refresh."),
    ("Attachment cannot be opened", "An uploaded attachment does not open."),
    ("Issue title overflows", "A long issue title breaks the table layout."),
    ("New user cannot log in", "A registered user cannot authenticate."),
    ("Logout leaves session active", "A logged-out session remains usable."),
    ("Empty form is submitted", "A form submits without mandatory information."),
    ("Status dropdown not updating", "The status selector does not retain its value."),
    ("Issue details page is blank", "Issue details are missing from the page."),
    ("CSV export has incorrect fields", "The CSV export contains unexpected fields."),
    ("Filter reset button fails", "Reset does not clear the selected filters."),
    ("User list is stale", "The users page does not reflect recent changes."),
    ("Manager cannot assign issue", "The project manager cannot assign an issue."),
    ("Tester cannot verify issue", "The tester cannot verify an issue fix."),
    ("Developer sees wrong project", "The issue displays the wrong project."),
    ("Comment timestamp is incorrect", "A comment displays the wrong time."),
    ("Required-field warning is missing", "An empty field has no warning."),
    ("Refresh clears form entries", "Refresh discards unsaved form entries."),
    ("Duplicate notification appears", "One action creates repeated notifications."),
]

ISSUE_TYPES = [
    "Bug",
    "Bug",
    "Feature Request",
    "Enhancement",
    "Support Ticket",
    "Technical Debt",
    "Bug",
]

SEVERITIES = ["Low", "Medium", "High", "Critical"]
PRIORITIES = ["Low", "Medium", "High", "Critical"]

STATUSES = [
    "Open",
    "In Progress",
    "Testing",
    "Resolved",
    "Closed",
    "Open",
    "In Progress",
    "Open",
    "Resolved",
    "Testing",
]

SHORT_DESCRIPTIONS = [
    "Reproduce the issue and verify the expected behavior.",
    "Validate the affected workflow with a test account.",
    "Check the page layout and confirm the fix.",
    "Test valid inputs and missing required fields.",
    "Confirm the change remains after refreshing the page.",
]


def move_account(cursor, old_email, new_email):
    """Move an older test account to its new Gmail address safely."""

    cursor.execute(
        "SELECT user_id FROM public.users WHERE email = %s",
        (old_email,),
    )
    old_row = cursor.fetchone()

    if old_row is None:
        return

    old_id = old_row[0]

    if old_email == new_email:
        return

    cursor.execute(
        "SELECT user_id FROM public.users WHERE email = %s",
        (new_email,),
    )
    target = cursor.fetchone()

    if target is None:
        cursor.execute(
            "UPDATE public.users SET email = %s WHERE user_id = %s",
            (new_email, old_id),
        )
        return

    target_id = target[0]

    if old_id == target_id:
        return

    # Preserve references to this user when merging a duplicate account.
    cursor.execute(
        "UPDATE public.projects SET manager_id = %s WHERE manager_id = %s",
        (target_id, old_id),
    )
    cursor.execute(
        "UPDATE public.issues SET reported_by = %s WHERE reported_by = %s",
        (target_id, old_id),
    )
    cursor.execute(
        "UPDATE public.issues SET assigned_to = %s WHERE assigned_to = %s",
        (target_id, old_id),
    )
    cursor.execute(
        "DELETE FROM public.users WHERE user_id = %s",
        (old_id,),
    )


def ensure_project(cursor, name, description, manager_id):
    cursor.execute(
        """
        SELECT project_id
        FROM public.projects
        WHERE project_name = %s
        ORDER BY project_id
        LIMIT 1
        """,
        (name,),
    )

    existing = cursor.fetchone()

    if existing:
        project_id = existing[0]

        cursor.execute(
            """
            UPDATE public.projects
            SET description = %s, manager_id = %s
            WHERE project_id = %s
            """,
            (description, manager_id, project_id),
        )

        return project_id

    cursor.execute(
        """
        INSERT INTO public.projects
            (project_name, description, manager_id)
        VALUES (%s, %s, %s)
        RETURNING project_id
        """,
        (name, description, manager_id),
    )

    return cursor.fetchone()[0]


def main():
    connection = psycopg2.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=os.getenv("DB_PORT", "5432"),
        dbname=os.getenv("DB_NAME", "bugflow_db"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
    )

    try:
        with connection:
            with connection.cursor() as cursor:

                # One-time backups. Existing backups are never overwritten.
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS
                        public.bugflow_backup_users_20261019
                    AS SELECT * FROM public.users
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS
                        public.bugflow_backup_projects_20261019
                    AS SELECT * FROM public.projects
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS
                        public.bugflow_backup_issues_20261019
                    AS SELECT * FROM public.issues
                """)

                # Reuse older development accounts with the new Gmail addresses.
                for old_email, new_email in LEGACY_EMAIL_MAP:
                    move_account(cursor, old_email, new_email)

                # Create/update the ten named demo accounts.
                for full_name, email, role in DEMO_USERS:
                    cursor.execute(
                        """
                        INSERT INTO public.users (
                            full_name, email, password_hash, role
                        )
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (email) DO UPDATE SET
                            full_name = EXCLUDED.full_name,
                            password_hash = EXCLUDED.password_hash,
                            role = EXCLUDED.role
                        """,
                        (
                            full_name,
                            email,
                            generate_password_hash(DEMO_PASSWORD),
                            role,
                        ),
                    )

                # Preserve the second existing Ravi account so it can still
                # be tested with its original email.
                cursor.execute(
                    """
                    UPDATE public.users
                    SET full_name = 'Ravi Kumar (Legacy)',
                        password_hash = %s,
                        role = 'Developer'
                    WHERE email = 'ravi@example.com'
                    """,
                    (generate_password_hash(DEMO_PASSWORD),),
                )

                cursor.execute(
                    """
                    SELECT user_id, email
                    FROM public.users
                    WHERE email = ANY(%s)
                    """,
                    ([row[1] for row in DEMO_USERS],),
                )
                user_ids = {
                    email: user_id
                    for user_id, email in cursor.fetchall()
                }

                managers = [
                    user_ids["joseph@gmail.com"],
                    user_ids["harshita@gmail.com"],
                ]

                developers = [
                    user_ids["charan@gmail.com"],
                    user_ids["ravi@gmail.com"],
                    user_ids["teja@gmail.com"],
                    user_ids["mathew@gmail.com"],
                ]

                testers = [
                    user_ids["harsha@gmail.com"],
                    user_ids["pavan@gmail.com"],
                    user_ids["navya@gmail.com"],
                ]

                # Rename the irrelevant imported-project label.
                cursor.execute(
                    """
                    SELECT project_id
                    FROM public.projects
                    WHERE project_name = 'GitHub Requests Issues'
                    """
                )
                old_projects = cursor.fetchall()

                for (old_project_id,) in old_projects:
                    cursor.execute(
                        """
                        SELECT project_id
                        FROM public.projects
                        WHERE project_name = 'Hospital Management System'
                          AND project_id <> %s
                        LIMIT 1
                        """,
                        (old_project_id,),
                    )
                    existing_hospital = cursor.fetchone()

                    if existing_hospital:
                        cursor.execute(
                            """
                            UPDATE public.issues
                            SET project_id = %s
                            WHERE project_id = %s
                            """,
                            (existing_hospital[0], old_project_id),
                        )
                        cursor.execute(
                            """
                            DELETE FROM public.projects
                            WHERE project_id = %s
                            """,
                            (old_project_id,),
                        )
                    else:
                        cursor.execute(
                            """
                            UPDATE public.projects
                            SET project_name = 'Hospital Management System',
                                description = %s
                            WHERE project_id = %s
                            """,
                            (
                                "Patient records, appointments and hospital workflows.",
                                old_project_id,
                            ),
                        )

                # Ensure the five relevant projects exist.
                project_ids = {}

                for index, (name, description) in enumerate(PROJECTS):
                    manager_id = managers[index % len(managers)]

                    project_ids[name] = ensure_project(
                        cursor, name, description, manager_id
                    )

                cursor.execute(
                    """
                    SELECT state_id, state_name
                    FROM public.workflow_states
                    """
                )

                states = {
                    name: state_id
                    for state_id, name in cursor.fetchall()
                }

                required_states = {
                    "Open", "In Progress", "Testing", "Resolved", "Closed"
                }

                if not required_states.issubset(states):
                    raise RuntimeError(
                        "workflow_states must contain Open, In Progress, "
                        "Testing, Resolved, and Closed."
                    )

                cursor.execute(
                    """
                    SELECT issue_id
                    FROM public.issues
                    ORDER BY issue_id
                    """
                )

                existing_issues = cursor.fetchall()

                project_names = [name for name, _ in PROJECTS]

                for index, (issue_id,) in enumerate(existing_issues):
                    catalog_index = index % len(ISSUE_CATALOG)
                    cycle_number = index // len(ISSUE_CATALOG) + 1

                    title, _ = ISSUE_CATALOG[catalog_index]

                    # Make repeated catalogue titles distinguishable while
                    # keeping every title short.
                    if cycle_number > 1:
                        title = f"{title} ({cycle_number})"

                    issue_type = ISSUE_TYPES[index % len(ISSUE_TYPES)]
                    description = SHORT_DESCRIPTIONS[
                        index % len(SHORT_DESCRIPTIONS)
                    ]

                    project_name = project_names[
                        (index + index // len(ISSUE_CATALOG))
                        % len(project_names)
                    ]
                    project_id = project_ids[project_name]

                    reporter_id = testers[index % len(testers)]

                    # Mix assigned and unassigned issues.
                    if index % 4 == 0:
                        assigned_to = None
                    else:
                        assigned_to = developers[
                            (index // 3) % len(developers)
                        ]

                    status = STATUSES[index % len(STATUSES)]

                    # A closed issue assigned to a developer becomes In Progress.
                    if assigned_to is not None and status == "Closed":
                        status = "In Progress"

                    severity = SEVERITIES[(index * 3 + 1) % len(SEVERITIES)]
                    priority = PRIORITIES[(index * 3 + 2) % len(PRIORITIES)]

                    cursor.execute(
                        """
                        UPDATE public.issues
                        SET
                            project_id = %s,
                            title = %s,
                            description = %s,
                            issue_type = %s,
                            severity = %s,
                            priority = %s,
                            state_id = %s,
                            reported_by = %s,
                            assigned_to = %s,
                            created_at = CURRENT_TIMESTAMP
                                - (%s * INTERVAL '1 day'),
                            updated_at = CURRENT_TIMESTAMP,
                            source_issue_number = NULL,
                            source_url = NULL,
                            labels = NULL,
                            comments_count = 0,
                            source_created_at = NULL,
                            source_closed_at = NULL,
                            is_imported = FALSE
                        WHERE issue_id = %s
                        """,
                        (
                            project_id,
                            title,
                            description,
                            issue_type,
                            severity,
                            priority,
                            states[status],
                            reporter_id,
                            assigned_to,
                            index % 45,
                            issue_id,
                        ),
                    )

        print("BugFlow demonstration data setup completed.")
        print(f"Existing issues updated: {len(existing_issues)}")
        print(f"Named Gmail demo accounts configured: {len(DEMO_USERS)}")
        print("All ten demo accounts use Gmail addresses.")
        print("Backups created before data changes.")
        print(f"Demo password: {DEMO_PASSWORD}")
        print("Sign in again to receive a fresh role-specific JWT.")

    finally:
        connection.close()


if __name__ == "__main__":
    main()