import os
import re
import json
import csv
from collections import defaultdict

# --- Configuration ---
REPO_PATH = "./your-repo-folder" # Change this to your local repo path
OUTPUT_FILE = "key_vault_audit.csv"

# Regex for Databricks: dbutils.secrets.get(scope="...", key="...")
databricks_re = re.compile(r'dbutils\.secrets\.get\s*\(\s*scope\s*=\s*["\']([^"\']+)["\']\s*,\s*key\s*=\s*["\']([^"\']+)["\']\)')

# Data storage: { "secret_name": [list_of_files_using_it] }
secret_usage = defaultdict(list)

def audit_repo():
for root, _, files in os.walk(REPO_PATH):
for file in files:
file_path = os.path.join(root, file)
rel_path = os.path.relpath(file_path, REPO_PATH)

# 1. Process ADF (JSON)
if file.endswith(".json"):
try:
with open(file_path, 'r', encoding='utf-8') as f:
content = f.read()
# Look for "secretName": "XYZ" pattern in ADF linked services
matches = re.findall(r'"secretName":\s*"([^"]+)"', content)
for secret in matches:
secret_usage[secret].append(f"ADF: {rel_path}")
except Exception as e:
print(f"Could not read {file}: {e}")

# 2. Process Databricks (Py, SQL, Scala)
elif file.endswith((".py", ".sql", ".scala", ".ipynb")):
try:
with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
content = f.read()
matches = databricks_re.findall(content)
for scope, key in matches:
# Storing as 'scope/key' to identify purpose
secret_usage[key].append(f"Databricks ({scope}): {rel_path}")
except Exception as e:
print(f"Could not read {file}: {e}")

# 3. Export to CSV
with open(OUTPUT_FILE, 'w', newline='') as f:
writer = csv.writer(f)
writer.writerow(["Secret Name", "Usage Count", "Locations Found"])

for secret, locations in secret_usage.items():
# Mark as potential duplicate if count > 1
writer.writerow([secret, len(locations), " | ".join(locations)])

print(f"Audit complete! Report saved to {OUTPUT_FILE}")

if __name__ == "__main__":
audit_repo()
