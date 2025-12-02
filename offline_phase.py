import os
import sys
import subprocess

def install_requirements():
    req_file = "requirements.txt"
    if not os.path.exists(req_file):
        print("⚠️ requirements.txt not found, skipping dependency installation.")
        return

    try:
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", "-r", req_file, "--break-system-packages"
        ])
        print("✅ Requirements installed system-wide")
        return
    except subprocess.CalledProcessError:
        print("⚠️ System installation failed, falling back to venv...")

    venv_dir = "venv"
    venv_python = os.path.join(venv_dir, "bin", "python")

    if not os.path.exists(venv_dir):
        subprocess.check_call([sys.executable, "-m", "venv", venv_dir])
        print("✅ Virtual environment created at", venv_dir)

    subprocess.check_call([venv_python, "-m", "ensurepip", "--upgrade"])
    subprocess.check_call([venv_python, "-m", "pip", "install", "--upgrade", "pip"])
    subprocess.check_call([venv_python, "-m", "pip", "install", "-r", req_file])
    print("✅ Requirements installed inside venv")

    if sys.executable != venv_python:
        print("🔄 Restarting script inside venv...")
        os.execv(venv_python, [venv_python] + sys.argv)

if __name__ == "__main__":
    if os.environ.get("DOCKER_CONTAINER") != "1":
        install_requirements()


from scipy.optimize import curve_fit
import numpy as np
import matplotlib.pyplot as plt
from AttackTree.attack_tree import AttackTree
from AttackTree.attack_path import AttackPath
from Risk.risk import RiskValue, ImpactCalculator


def read_attack_path(name, file_path):
    try:
        print(f"*********** Reading {name} Attack File ***********")
        ap = AttackPath()
        ap.import_attack_path_from_file(file_path)
        return ap
    except Exception as e:
        print(f"[Warning] Could not read {name} Attack file: {e}")
        return None

def read_attack_tree(file_path, start_date=None, end_date=None):
    try:
        at = AttackTree()
        at.import_attack_tree_from_file(file_path, start_date, end_date)
        return at
    except Exception as e:
        print(f"[Warning] Could not read attack tree from {file_path}: {e}")
        return None

def calculate_and_display_feasibility(name, attack_tree):
    feasibility = attack_tree.calculate_attack_feasibility(attack_tree, 0)
    classification = RiskValue.classify_feasibility(feasibility)
    print(f"[{name}] Feasibility Value: {feasibility}")
    print(f"[{name}] Feasibility Classification: {classification}")
    return feasibility, classification

def calculate_and_display_risk(name, impact, feasibility, feasibility_classification, impact_classification):
    risk_val = RiskValue(impact=impact, overall_feasibility=feasibility)
    risk_score = risk_val.calculate_risk()
    classification = RiskValue.classify_risk(impact_classification, feasibility_classification)
    print(f"[{name}] Calculated Risk: {risk_score}")
    print(f"[{name}] Risk Classification: {classification}")
    RiskValue.display_risk_matrix()
    return risk_score, classification

def serialize_results(name, attack_tree_obj, attack_tree_file, impact, feasibility, risk_score, risk_classification, risk_file):
    try:
        attack_tree_obj.serialize_to_openxsam_attack_tree(attack_tree_obj, attack_tree_file)
        RiskValue.serialize_to_openxsam_risk_value(impact, feasibility, risk_score, risk_classification, risk_file)
        print(f"[{name}] Results serialized successfully.")
    except Exception as e:
        print(f"[Warning] Failed to serialize results for {name}: {e}")


usecase_dir = "Usecases"
usecase_files = [f for f in os.listdir(usecase_dir) if f.endswith("_attack_tree.txt")]

if not usecase_files:
    print(f"No attack tree files found in {usecase_dir}. Please add files and retry.")
    sys.exit(1)

print("Detected the following use case attack trees:")
for i, f in enumerate(usecase_files, 1):
    print(f"{i}. {f}")

selection = input("Enter comma-separated numbers of use cases to run (or press Enter for all): ").strip()
if selection:
    try:
        selected_indices = [int(x)-1 for x in selection.split(",")]
        usecase_files = [usecase_files[i] for i in selected_indices]
    except Exception as e:
        print(f"Invalid selection, running all use cases. ({e})")


impact_calculator = ImpactCalculator()
ps_level, ol_level, fl_level, pr_level = 'slightly injured', 'low', '$0-$10K', 'minor'
overall_impact = impact_calculator.calculate_overall_impact(ps_level, ol_level, fl_level, pr_level)
impact_classification = impact_calculator.classify_impact(overall_impact)
print(f"Overall Impact Score: {overall_impact}")
print(f"Impact Classification: {impact_classification}")


results_dir = "Results/Initial_phase_results"
os.makedirs(results_dir, exist_ok=True)

for filename in usecase_files:
    usecase_name = filename.split("_attack_tree.txt")[0]
    attack_tree_path = os.path.join(usecase_dir, filename)
    
    print(f"**************** Processing use case: {usecase_name}********************")
    
    attack_tree = read_attack_tree(attack_tree_path)
    if not attack_tree:
        continue

    try:
        attack_tree.visualize_attack_tree(usecase_name)
    except Exception as e:
        print(f"[Warning] Failed to visualize attack tree for {usecase_name}: {e}")

    feasibility, feasibility_class = calculate_and_display_feasibility(usecase_name, attack_tree)
    risk, risk_class = calculate_and_display_risk(usecase_name, overall_impact, feasibility, feasibility_class, impact_classification)

    tree_output_file = os.path.join(results_dir, f"initial_attack_tree_{usecase_name}.osam")
    risk_output_file = os.path.join(results_dir, f"initial_risk_value_{usecase_name}.osam")
    serialize_results(usecase_name, attack_tree, tree_output_file, overall_impact, feasibility, risk, risk_class, risk_output_file)

print("\nProcessing completed for all selected use cases.")
