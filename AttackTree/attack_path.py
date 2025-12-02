from AttackTree.attack_step import AttackStep
from AttackTree.attack_tree import AttackTree #Just for testing (To be removed later)
from AttackTree.CVSS import Metric
from graphviz import Digraph
import numpy as np
from scipy.optimize import curve_fit
import matplotlib.pyplot as plt
from datetime import datetime
from sklearn.linear_model import LinearRegression

smoothing_factors = {
    "linear": 0.001,       
    "sigmoid": 0.01,     
    "polynomial": 0.04,  
    "logarithmic": 0.005,  
    "gompertz": 0.01,   
    "weibull": 0.01 
}

class AttackPath:
    def __init__(self, attack_steps: list = None):
        self.initial_guess = None
        if attack_steps is None:
            self.attack_steps = []
        else:
            self.attack_steps = attack_steps

    def add_attack_step(self, attack_step: AttackStep):
        self.attack_steps.append(attack_step)

    def find_step_by_id(self, id):
        for step in self.attack_steps:
            if step.id == id:
                return step
        return None

    def update_attack_step_feasibility(self, step_id, new_feasibility):
        step = self.find_step_by_id(step_id)
        if step:
            step.feasibility = new_feasibility

    def import_attack_path_from_file(self, file_path: str):
        try:
            with open(file_path, 'r') as file:
                next(file)
                for line in file:
                    parts = line.strip().split(',')
                    if len(parts) >= 2:
                        ID = parts[0].strip()
                        Description = parts[1].strip()

                        attack_step = AttackStep(ID, Description)

                        if len(parts) >= 6:
                            attack_step.av = float(parts[2].strip())
                            attack_step.ac = float(parts[3].strip())
                            attack_step.pr = float(parts[4].strip())
                            attack_step.ui = float(parts[5].strip())
                        else:
                            attack_step.av = -1
                            attack_step.ac = -1
                            attack_step.pr = -1
                            attack_step.ui = -1

                        self.add_attack_step(attack_step)
        except FileNotFoundError:
            print(f"The file {file_path} was not found.")
        except Exception as e:
            print(f"An error occurred while reading the file: {e}")

    
    def visualize_attack_path(self, attack_tree, name):
        dot = Digraph()

        def add_nodes_edges(node, highlighted=False):
            for step in self.attack_steps:
                if node.id == step.id:
                    highlighted = True
                    break

            if highlighted:
                dot.node(node.id, f"{node.name}", color="red", style="filled", fillcolor="lightcoral")
            else:
                dot.node(node.id, f"{node.name}")

            if node.children and hasattr(node, 'gate'):
                gate_type = node.gate
                if gate_type == "AND":
                    shape = "rect"
                elif gate_type == "OR":
                    shape = "ellipse"
                else:
                    gate_type = "AND"
                    shape = "rect"

                gate_node_id = f"{node.id}_gate"

                if highlighted:
                    dot.node(gate_node_id, label=gate_type, shape=shape, color="red", style="filled", fillcolor="lightcoral")
                else:
                    dot.node(gate_node_id, label=gate_type, shape=shape)

                dot.edge(node.id, gate_node_id, color="red" if highlighted else "black")

                for child in node.children:
                    add_nodes_edges(child, highlighted=False)

                    if child.id in [step.id for step in self.attack_steps]:
                        dot.edge(gate_node_id, child.id, color="red", penwidth="2")
                    else:
                        dot.edge(gate_node_id, child.id)
            else:
                for child in node.children:
                    add_nodes_edges(child, highlighted=False)

                    if child.id in [step.id for step in self.attack_steps]:
                        dot.edge(node.id, child.id, color="red", penwidth="2")
                    else:
                        dot.edge(node.id, child.id)

        if attack_tree.root:
            add_nodes_edges(attack_tree.root)
        else:
            print("No root node found in the attack tree.")

        dot.render(f"Results/Initial_phase_results/attack_path_over_tree_{name}", format="png")
        dot.render(f"Results/Initial_phase_results/attack_path_over_tree_{name}", format="pdf")

        dot.view()