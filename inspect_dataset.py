
import csv
import os

filename = "bugflow_source_issues.csv"

if not os.path.exists(filename):
    print("CSV file not found!")
else:
    with open(filename, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        print("Column names:")
        print(reader.fieldnames)

        records = list(reader)

        print("\nTotal records:", len(records))
        print("\nFirst 3 records:")

        for record in records[:3]:
            print("\nTitle:", record.get("title", ""))
            print("State:", record.get("state", ""))
            print("Labels:", record.get("labels", ""))
            print("URL:", record.get("url", ""))
