import time
import csv
import requests

API_URL = "https://api.github.com/repos/psf/requests/issues"
MAX_RECORDS = 500
PER_PAGE = 100

records = []
page = 1

while len(records) < MAX_RECORDS:
    print(f"Fetching page {page}...")

   
    success = False

    for attempt in range(3):
        try:
            response = requests.get(
                API_URL,
                params={
                    "state": "all",
                    "per_page": PER_PAGE,
                    "page": page
                },
                headers={
                    "Accept": "application/vnd.github+json"
                },
                timeout=30
            )

            response.raise_for_status()
            items = response.json()
            success = True
            break

        except requests.RequestException as error:
            print(f"Request attempt {attempt + 1} failed: {error}")

            if attempt < 2:
                wait_seconds = 3 * (attempt + 1)
                print(f"Retrying in {wait_seconds} seconds...")
                time.sleep(wait_seconds)

    if not success:
        print("Could not download this page after 3 attempts.")
        break


    if not items:
        print("No more records available.")
        break

    for item in items:
        if "pull_request" in item:
            continue

        records.append({
            "issue_id": item["number"],
            "title": item["title"] or "",
            "description": item["body"] or "",
            "state": item["state"],
            "labels": ", ".join(
                label["name"] for label in item["labels"]
            ),
            "created_at": item["created_at"],
            "closed_at": item["closed_at"] or "",
            "comments": item["comments"],
            "url": item["html_url"]
        })

        if len(records) >= MAX_RECORDS:
            break

    print(f"Actual issues collected: {len(records)}")

    page += 1

filename = "bugflow_source_issues.csv"

fieldnames = [
    "issue_id",
    "title",
    "description",
    "state",
    "labels",
    "created_at",
    "closed_at",
    "comments",
    "url"
]

with open(filename, "w", newline="", encoding="utf-8-sig") as file:
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(records)

print("\nDataset collection completed!")
print("Total issue records:", len(records))
print("Saved file:", filename)
