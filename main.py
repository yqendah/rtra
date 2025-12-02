import subprocess
import sys

def run_offline_phase():
    subprocess.run(["python3", "offline_phase.py"])

def run_online_phase():
    subprocess.run(["python3", "online_phase.py"])

if __name__ == "__main__":
    run_offline_phase()
    run_online_phase()
