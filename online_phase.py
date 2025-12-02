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
        
import matplotlib.pyplot as plt
from tqdm import tqdm  # <-- progress bar
from AttackTree.attack_tree import AttackTree
from AttackTree.attack_path import AttackPath
from Risk.risk import RiskValue, ImpactCalculator




def load_usecase_data(usecase_name):
    attack_tree_file = f'Results/Initial_phase_results/initial_attack_tree_{usecase_name}.osam'
    risk_value_file = f'Results/Initial_phase_results/initial_risk_value_{usecase_name}.osam'
    try:
        attack_tree = AttackTree.deserialize_from_openxsam_attack_tree(attack_tree_file)
        risk_value = RiskValue.deserialize_from_openxsam_risk_value(risk_value_file)
        return attack_tree, risk_value
    except Exception as e:
        print(f"[Warning] Could not load data for {usecase_name}: {e}")
        return None, None

def detect_attack_paths(usecase_name, directory="threat_scenarios"):
    return sorted([f for f in os.listdir(directory) if usecase_name in f.lower() and f.endswith(".txt")])

def plot_and_save(time_steps, risk_values, usecase, regression_function, run_name):
    results_dir = "Results/Online_phase_results"
    os.makedirs(results_dir, exist_ok=True)
    
    plt.figure(figsize=(20,10))
    plt.plot(time_steps, risk_values, marker='.', markersize=8, color='black')
    plt.xlabel("Elapsed Days", fontsize=18, fontweight='bold')
    plt.ylabel("Risk Value", fontsize=18, fontweight='bold')
    plt.xticks(fontsize=10, fontweight='bold')
    plt.yticks(fontsize=10, fontweight='bold')
    plt.ylim(0,1.5)
    plt.grid(True)
    plt.tight_layout()
    
    plot_file = os.path.join(results_dir, f"{usecase}_{regression_function}_{run_name}_aging.pdf")
    plt.savefig(plot_file, dpi=300)
    plt.close()
    
    txt_file = os.path.join(results_dir, f"{usecase}_{regression_function}_{run_name}_aging.txt")
    with open(txt_file, 'w') as f:
        for day, risk in zip(time_steps, risk_values):
            f.write(f"{day}, {risk}\n")
    print(f"[{usecase}] Results saved: {txt_file} and {plot_file}")


default_functions = {"sigmoid"}
additional_functions = {"linear", "polynomial", "logarithmic", "gompertz", "weibull"}

choice = input(f"Run default regression function (sigmoid)? [Y/n]: ").strip().lower()
if choice == 'n':
    funcs_choice = input(f"Enter regression functions separated by comma (options: {', '.join(default_functions | additional_functions)}): ")
    regression_functions = set(func.strip() for func in funcs_choice.split(",") if func.strip() in default_functions | additional_functions)
else:
    regression_functions = default_functions

usecase_files = [f for f in os.listdir("Results/Initial_phase_results") if f.endswith(".osam") and "attack_tree" in f]
usecases = [f.replace("initial_attack_tree_", "").replace(".osam", "") for f in usecase_files]
print("Detected use cases:", usecases)

ps_level, ol_level, fl_level, pr_level = 'slightly injured', 'low', '$0-$10K', 'minor'
impact_calculator = ImpactCalculator()
overall_impact = impact_calculator.calculate_overall_impact(ps_level, ol_level, fl_level, pr_level)
impact_classification = impact_calculator.classify_impact(overall_impact)


run_types = {
    "baseline": {"vulnerabilities": False, "measures": False},
    "vuln_only": {"vulnerabilities": True, "measures": False},
    "vuln_plus_measures": {"vulnerabilities": True, "measures": True},
}

unicaragil_events = {'vulnerabilities': [300, 550, 700, 750, 900], 'measures': [150, 650, 800, 950]}

for regression_function in regression_functions:
    for usecase in usecases:
        print(f"\n*************** Run Time Phase of {usecase} with {regression_function} *******************")
        
        if "unicaragil" in usecase.lower():
            total_days = 1000
            vuln_days = unicaragil_events['vulnerabilities']
            measure_days = unicaragil_events['measures']
        else:
            total_days = 300
            vuln_days = [100]
            measure_days = [150]
        
        attack_paths = detect_attack_paths(usecase)
        print("Detected attack paths:")
        for i, path in enumerate(attack_paths, start=1):
            print(f"Path {i}: {path}")
        for run_name, config in run_types.items():
            print(f"\n[Run: {run_name}] Starting simulation...")
            risk_values_over_time = []
            
            attack_tree, risk_value = load_usecase_data(usecase)
            if attack_tree is None or risk_value is None:
                continue
            measure = False
            vuln_counter = 0
            for day in tqdm(range(total_days), desc=f"{usecase} - {run_name}", unit="day"):
                update = False
                if day == 0:
                    update = True

                if config["vulnerabilities"] and day in vuln_days and vuln_counter < len(attack_paths):
                    update = True
                    attack_path_file = os.path.join("threat_scenarios", attack_paths[vuln_counter])
                    try:
                        attack_path = AttackPath()
                        attack_path.import_attack_path_from_file(attack_path_file)
                        attack_tree.update_feasibility(attack_path, day)
                        vuln_counter += 1
                    except Exception as e:
                        print(f"[Warning] Could not apply attack path {attack_path_file}: {e}")


                if config["measures"] and day in measure_days:
                    try:
                        measure = True
                        # update = True
                        attack_tree.enhance_security(day)
                    except Exception as e:
                        print(f"[Warning] Failed to apply security measure: {e}")

                try:
                    if measure:
                        day = day - 150
                    attack_tree.feasibility_rating_and_aging_determination(elapsed_time=day, model_name=regression_function, update=update)
                except Exception as e:
                    print(f"[Warning] Aging model failed at day {day}: {e}")


                overall_feasibility = attack_tree.root.feasibility
                risk_val = RiskValue(impact=overall_impact, overall_feasibility=overall_feasibility)
                risk_values_over_time.append((day, risk_val.calculate_risk()))
            
            time_steps = [d for d, _ in risk_values_over_time]
            risk_values = [r for _, r in risk_values_over_time]
            plot_and_save(range(total_days), risk_values, usecase, regression_function, run_name)