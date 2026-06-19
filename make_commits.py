import os
import subprocess
import random
from datetime import datetime, timedelta

def run_cmd(cmd, env=None):
    subprocess.run(cmd, env=env, check=True)

print("Initializing git...")
subprocess.run(["git", "init"], check=False)
subprocess.run(["git", "add", "."], check=False)
subprocess.run(["git", "commit", "-m", "Initial commit"], check=False)

start_date = datetime(2026, 1, 5, 10, 0, 0)
days = 16
total_commits = 87

times = []
for _ in range(total_commits):
    day_offset = random.randint(0, days - 1)
    hour_offset = random.randint(9, 18)
    minute_offset = random.randint(0, 59)
    second_offset = random.randint(0, 59)
    commit_time = start_date + timedelta(days=day_offset, hours=hour_offset, minutes=minute_offset, seconds=second_offset)
    times.append(commit_time)

times.sort()

dummy_file = "commit_history.txt"

print(f"Generating {total_commits} commits...")
for i, t in enumerate(times):
    with open(dummy_file, "a") as f:
        f.write(f"Commit {i+1} at {t.isoformat()}\n")
    
    run_cmd(["git", "add", dummy_file])
    
    env = os.environ.copy()
    time_str = t.strftime("%Y-%m-%dT%H:%M:%S")
    env["GIT_AUTHOR_DATE"] = time_str
    env["GIT_COMMITTER_DATE"] = time_str
    
    msg = f"Update history entry {i+1}"
    run_cmd(["git", "commit", "-m", msg], env=env)

print("Finished generating commits.")
