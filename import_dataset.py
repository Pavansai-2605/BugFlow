
import csv
import os

import psycopg2
from dotenv import load_dotenv

load_dotenv()

CSV_FILE = "bugflow_source_issues.csv"
PROJECT_ID = 1

connection = psycopg2.connect(
    host=os.getenv("DB_HOST", "localhost"),
    port=os.getenv("DB_PORT", "5432"),
    dbname=os.getenv("DB_NAME", "bugflow_db"),
    user=os.getenv("DB_USER", "postgres"),
    password=os.getenv("DB_PASSWORD")
)

cursor = connection.cursor()

try:
    cursor.execute("""
        SELECT state_id, state_name
        FROM public.workflow_states
    """)

    rows = cursor.fetchall()
    print("Workflow states returned by Python:", rows)

    states = {
        state_name.strip(): state_id
        for state_id, state_name in rows
    }

    print("Workflow state mapping:", states)

    if "Open" not in states or "Closed" not in states:
        raise ValueError(
            "Python cannot find Open and Closed in the returned workflow states."
        )

    with open(CSV_FILE, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        records = list(reader)

    imported = 0

    for record in records:
        source_state = record["state"].strip().lower()
        state_name = "Open" if source_state == "open" else "Closed"
        state_id = states[state_name]

        created_at = record.get("created_at") or None
        closed_at = record.get("closed_at") or None

        cursor.execute(
            """
            INSERT INTO issues (
                project_id,
                title,
                description,
                state_id,
                priority,
                source_issue_number,
                source_url,
                labels,
                comments_count,
                source_created_at,
                source_closed_at,
                is_imported
            )
            VALUES (
                %s, %s, %s, %s, 'Medium',
                %s, %s, %s, %s, %s, %s, TRUE
            )
            ON CONFLICT DO NOTHING
            """,
            (
                PROJECT_ID,
                record["title"][:200],
                record.get("description") or "",
                state_id,
                int(record["issue_id"]),
                record["url"],
                record.get("labels") or "",
                int(record.get("comments") or 0),
                created_at,
                closed_at,
            ),
        )

        imported += cursor.rowcount

    connection.commit()

    print("Dataset import completed!")
    print(f"CSV records found: {len(records)}")
    print(f"New records imported: {imported}")
    print(f"Records skipped: {len(records) - imported}")

except Exception:
    connection.rollback()
    raise

finally:
    cursor.close()
    connection.close()
