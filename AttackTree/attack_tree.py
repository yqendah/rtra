import networkx as nx
import matplotlib.pyplot as plt
import graphviz
from AttackTree.attack_node import AttackNode
from AttackTree.CVSS import Metric
from AttackTree.cve_fetcher import CVEFetcher
from graphviz import Digraph
import xml.etree.ElementTree as ET
import numpy as np
from scipy.optimize import curve_fit
import numpy as np
import matplotlib.pyplot as plt
import requests
import json
from nvd_api import NvdApiClient
import re
import datetime
from collections import defaultdict
import csv
import os
from functools import partial
import time


CVSS_V31_STR = "cvssMetricV31"
CVSS_V30_STR = "cvssMetricV30"
CVSS_V20_STR = "cvssMetricV2"

initial_guess = []
sigma = None
nvd_api_key = "Insert your key here"
base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0/"
headers = {'apiKey': nvd_api_key}
client = NvdApiClient()
client = NvdApiClient(wait_time= 10, api_key=nvd_api_key)
id_to_cves_map = {}

class AttackTree:
    def __init__(self):
        self.nodes = {}
        self.root = None
        
    def clean_keywords(self, text):
        stop_words = {
            "the", "and", "via", "with", "from", "this", "that",
            "a", "an", "or", "in", "on", "to", "of", "for", "by", "as"
        }
        words = re.findall(r'\b[a-zA-Z]{3,}\b', text.lower())
        return [w for w in words if w not in stop_words]
    
    
    def get_responses(self, match_count, params, cve_hits):
        response = requests.get(self.base_url, headers=self.headers, params=params)
        response.raise_for_status()
        data = response.json()
        entries = data.get("vulnerabilities", [])
        if len(entries) < 10:
            print(f'Only {len(entries)} CVEs was found, trying lower')
            match_count = match_count - 1
            cve_hits = defaultdict(lambda: {"match_count": match_count, "cve": None})
            self.get_responses(match_count, params, cve_hits)
        return response, cve_hits
            

    def fetch_cves(self, attack_node, start_date=None, end_date=None, min_cves=10):
        keywords = self.clean_keywords(f"{attack_node.name} {attack_node.description}")
        keywords = list(dict.fromkeys(keywords))

        if not keywords:
            print(f"No useful keywords for node {attack_node.id}")
            return

        print(f"Keywords for node {attack_node.id}: {keywords}")

        fetcher = CVEFetcher(base_url, headers, keywords, start_date, end_date)
        top_cves = fetcher.fetch_cves()

        if not top_cves:
            print(f"No CVEs found for node {attack_node.id}")
            return

        sorted_cves = sorted(
            top_cves,
            key=lambda x: (
                x[1]["cve"].get("metrics", {})
                .get("cvssMetricV31", [{}])[0]
                .get("cvssData", {})
                .get("baseScore")
                or x[1]["cve"].get("metrics", {})
                .get("cvssMetricV30", [{}])[0]
                .get("cvssData", {})
                .get("baseScore")
                or x[1]["cve"].get("metrics", {})
                .get("cvssMetricV2", [{}])[0]
                .get("cvssData", {})
                .get("baseScore")
                or float('inf') 
            )
        )



        base_time = 0 
        time_step = 30 
        simulated_time = base_time

        for cve_id, data in sorted_cves:

            try:
                cve = data["cve"]

                metrics = cve.get("metrics", {})
                if CVSS_V31_STR in metrics:
                    cvss = metrics[CVSS_V31_STR][0]["cvssData"]
                elif CVSS_V30_STR in metrics:
                    cvss = metrics[CVSS_V30_STR][0]["cvssData"]
                elif CVSS_V20_STR in metrics:
                    cvss = metrics[CVSS_V20_STR][0]["cvssData"]
                    av = float(Metric.AttackVector.from_str(cvss["accessVector"].lower()).value)
                    ac = float(Metric.AccessComplexity.from_str(cvss["accessComplexity"].lower()).value)
                    pr = 0.27 
                    ui = 0.62
                    attack_node.update_histories(av, ac, pr, ui, simulated_time)
                    print(f"[+] CVE {cve_id} (v2) added to node {attack_node.id} at (time={simulated_time})")
                    simulated_time += time_step
                    continue
                else:
                    continue

                av = float(Metric.AttackVector.from_str(cvss["attackVector"].lower()).value)
                ac = float(Metric.AttackComplexity.from_str(cvss["attackComplexity"].lower()).value)
                pr = float(Metric.PrivilegeRequired.from_str(cvss["privilegesRequired"].lower()).value)
                ui = float(Metric.UserInteraction.from_str(cvss["userInteraction"].lower()).value)

                attack_node.update_histories(av, ac, pr, ui, simulated_time)
                simulated_time += time_step
                print(f"[+] CVE {cve_id} added to node {attack_node.id} at (time={simulated_time})")

            except Exception as ex:
                print(f"[!] Error processing CVE {cve_id}: {ex}")

    def import_attack_tree_from_file(self, filename, start_date, end_date):
        with open(filename, 'r') as file:
            lines = file.readlines()

        current_node = None

        for line in lines:

            if line == "\n":
                self.fetch_cves(current_node, start_date, end_date)
                self.nodes[current_node.id] = current_node
                current_node = None
                continue

            line = line.strip()
            if not line:
                continue

            if line.startswith("ID:"):
                
                node_id = line.split(":")[1].strip()
                current_node = AttackNode(id=node_id, node_type=None, name=None, description=None, feasibility=None)

            elif line.startswith("Node type:"):
                current_node.node_type = line.split(":")[1].strip()

            elif line.startswith("Name:"):
                current_node.name = line.split(":")[1].strip()

            elif line.startswith("Description:"):
                current_node.description = line.split(":")[1].strip()

            elif line.startswith("Gate:"):
                current_node.gate = line.split(":")[1].strip()

            elif line.startswith("Parent:"):
                current_node.parent = line.split(":")[1].strip()

            elif line.startswith("AV:"):
                current_node.av = Metric.AttackVector.from_str(line.split(":")[1].strip()).value

            elif line.startswith("AC:"):
                current_node.ac = Metric.AttackComplexity.from_str(line.split(":")[1].strip()).value

            elif line.startswith("PR:"):
                current_node.pr = Metric.PrivilegeRequired.from_str(line.split(":")[1].strip()).value

            elif line.startswith("UI:"):
                current_node.ui = Metric.UserInteraction.from_str(line.split(":")[1].strip()).value
     
        with open("id_to_cves_map.csv", "w", newline="") as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(["AttackNodeID", "CVE_IDs"])
            for node_id, cves in id_to_cves_map.items():
                writer.writerow([node_id, ";".join(cves)])
        
        for node in self.nodes.values():
            if node.parent and node.parent in self.nodes:
                parent_node = self.nodes[node.parent]
                parent_node.add_child(node)
                node.calc_feasibility()
                node.update_histories(node.av,node.ac, node.pr, node.ui,0)

        self.root = self.nodes.get("0")

        return self.nodes
    
    def find_node_by_id(self, node_id):
        return self.nodes.get(node_id)
    
    def update_attack_step_feasibility(self, node_id, new_feasibility):
        node = self.find_node_by_id(node_id)
        if node:
            node.feasibility = new_feasibility

    def visualize_attack_tree(self, name):
        

        dot = Digraph()

        def add_nodes_edges(node):

            dot.node(node.id, f"{node.name}")
            
            
            if node.children:
                gate_node_id = f"{node.id}_gate"

                if hasattr(node, 'gate'):
                    gate_type = node.gate
                    if gate_type == "AND":
                        shape = "record"
                    elif gate_type == "OR":
                        shape = "ellipse"
                    else:
                        shape = "diamond"
                else:
                    gate_type = " "
                    shape = "diamond"

                dot.node(gate_node_id, label=gate_type, shape=shape)

                dot.edge(node.id, gate_node_id)

                for child in node.children:
                    dot.edge(gate_node_id, child.id)
                    add_nodes_edges(child)

        if self.root:
            add_nodes_edges(self.root)
        else:
            print("No root node found.")

        dot.render(f"Results/Initial_phase_results/attack_tree_{name}", format="png")
        dot.render(f"Results/Initial_phase_results/attack_tree_{name}", format="pdf")
        dot.view()

    @staticmethod
    def serialize_to_openxsam_attack_tree(attack_tree, file_path):
        def serialize_node(node):
            node_element = ET.Element('AttackNode')
            
            ET.SubElement(node_element, 'ID').text = node.id
            ET.SubElement(node_element, 'NodeType').text = node.node_type
            ET.SubElement(node_element, 'Name').text = node.name
            ET.SubElement(node_element, 'Description').text = node.description
            ET.SubElement(node_element, 'Feasibility').text = str(node.feasibility)
            ET.SubElement(node_element, 'Gate').text = node.gate
            ET.SubElement(node_element, 'AV').text = str(node.av) 
            ET.SubElement(node_element, 'AC').text = str(node.ac)  
            ET.SubElement(node_element, 'PR').text = str(node.pr) 
            ET.SubElement(node_element, 'UI').text = str(node.ui)  
            ET.SubElement(node_element, 'Parent').text = node.parent if node.parent else "None"

            av_history = ','.join(f"({t[0]},{t[1]})" for t in node.av_history)
            ET.SubElement(node_element, 'AVHistory').text = av_history

            ac_history = ','.join(f"({t[0]},{t[1]})" for t in node.ac_history)
            ET.SubElement(node_element, 'ACHistory').text = ac_history

            pr_history = ','.join(f"({t[0]},{t[1]})" for t in node.pr_history)
            ET.SubElement(node_element, 'PRHistory').text = pr_history

            ui_history = ','.join(f"({t[0]},{t[1]})" for t in node.ui_history)
            ET.SubElement(node_element, 'UIHistory').text = ui_history


            for child in node.children:
                child_element = serialize_node(child)
                node_element.append(child_element)
            
            return node_element
        
        root_element = ET.Element('AttackTree')
        
        if attack_tree.root:
            root_node_element = serialize_node(attack_tree.root)
            root_element.append(root_node_element)
        else:
            print("No root node found in the attack tree.")
        
        output_dir = 'Results/Initial_phase_results'
        os.makedirs(output_dir, exist_ok=True)
        file_name = file_path.replace("Results/Initial_phase_results/", "")
        file_path = os.path.join(output_dir, file_name)
        tree = ET.ElementTree(root_element)
        with open(file_path, 'wb') as file:
            tree.write(file, encoding='utf-8', xml_declaration=True)

    @staticmethod
    def deserialize_from_openxsam_attack_tree(file_path):
        def parse_node(node_element, attack_tree, is_root=False):
            def safe_float(value):
                """Convert a string to float, handling 'None' or invalid values."""
                try:
                    if value is not None and value.strip().lower() != 'none':
                        return float(value)
                    else:
                        return None
                except ValueError:
                    return None

            def time_to_float(time_str):
                if ':' in time_str:
                    h, m, s = time_str.split(':')
                    return int(h) * 3600 + int(m) * 60 + float(s)
                return float(time_str)

            def safe_tuple(s):
                try:
                    s = s.strip().strip('()')
                    parts = s.split(',')
                    if len(parts) != 2:
                        return ()
                    return float(parts[0]), float(parts[1])
                except Exception:
                    return ()

            node_id = node_element.find('ID').text
            node_type = node_element.find('NodeType').text
            name = node_element.find('Name').text
            description = node_element.find('Description').text
            feasibility_text = node_element.find('Feasibility').text
            gate = node_element.find('Gate').text
            av = safe_float(node_element.find('AV').text)
            ac = safe_float(node_element.find('AC').text)
            pr = safe_float(node_element.find('PR').text)
            ui = safe_float(node_element.find('UI').text)
            parent_id = node_element.find('Parent').text
            parent_id = parent_id if parent_id != "None" else None

            feasibility = safe_float(feasibility_text)
            
            def sanitize_history(history):
                sanitized = []
                i = -1
                for value, time in history:
                    if time < 0:
                        time = 0
                        time = i
                        i = i - 1
                    sanitized.append((value, time))
                return sanitized

            av_history_str = node_element.find('AVHistory').text
            if av_history_str:
                av_history = list(map(safe_tuple, av_history_str.split('),(')))
            else:
                av_history = []

            ac_history_str = node_element.find('ACHistory').text
            if ac_history_str:
                ac_history = list(map(safe_tuple, ac_history_str.split('),(')))
            else:
                ac_history = []
            pr_history_str = node_element.find('PRHistory').text
            if pr_history_str:
                pr_history = list(map(safe_tuple, pr_history_str.split('),(')))
            else:
                pr_history = []

            ui_history_str = node_element.find('UIHistory').text
            if ui_history_str:
                ui_history = list(map(safe_tuple, ui_history_str.split('),(')))

            else:
                ui_history = []
            node = AttackNode(
                id=node_id, node_type=node_type, name=name, description=description,
                feasibility=feasibility, gate=gate, av=av, ac=ac, pr=pr, ui=ui, parent=parent_id,
                av_history=av_history, ac_history=ac_history, pr_history=pr_history, ui_history=ui_history
            )

            attack_tree.nodes[node_id] = node

            for child_element in node_element.findall('AttackNode'):
                child_node = parse_node(child_element, attack_tree)
                node.children.append(child_node)

            return node

        tree = ET.parse(file_path)
        root = tree.getroot()

        attack_tree = AttackTree()
        attack_tree.nodes = {} 

        if root:
            root_node_element = root.find('AttackNode')
            if root_node_element is not None:
                root_node = parse_node(root_node_element, attack_tree)
                attack_tree.root = root_node
            else:
                print("No root node found in the attack tree file.")

        return attack_tree

    

    def update_attack_node_feasibility(self, node_id, new_feasibility):
        node = self.find_node_by_id(node_id)
        if node:
            node.feasibility = new_feasibility

    def calculate_attack_feasibility(self, attack_tree, time):
        def calculate_node_feasibility(node):
            if not node.children:
                node.Feasibility= node.calc_feasibility()
                return node.Feasibility
                
            child_feasibilities = []
            for child in node.children:
                child_feasibility = calculate_node_feasibility(child)
                if child_feasibility is not None:
                    child_feasibilities.append(child_feasibility)
            if hasattr(node, 'gate'):
                if node.gate == "AND":
                    av_objects = [child.av for child in node.children if hasattr(child, 'av')]
                    ac_objects = [child.ac for child in node.children if hasattr(child, 'ac')]
                    pr_objects = [child.pr for child in node.children if hasattr(child, 'pr')]
                    ui_objects = [child.ui for child in node.children if hasattr(child, 'ui')]

                    max_av = max(av_objects, key=lambda x: x) if av_objects else None
                    max_ac = max(ac_objects, key=lambda x: x) if ac_objects else None
                    max_pr = max(pr_objects, key=lambda x: x) if pr_objects else None
                    max_ui = max(ui_objects, key=lambda x: x) if ui_objects else None

                    node.av = max_av
                    node.ac = max_ac
                    node.pr = max_pr
                    node.ui = max_ui

                    node.feasibility= node.calc_feasibility()

                    self.update_attack_node_feasibility(node.id, node.feasibility)

                elif node.gate == "OR":
                    if child_feasibilities:
                        max_feasibility_child = node.children[child_feasibilities.index(max(child_feasibilities))]

                        node.av = max_feasibility_child.av
                        node.ac = max_feasibility_child.ac
                        node.pr = max_feasibility_child.pr
                        node.ui = max_feasibility_child.ui
                        
                        node.feasibility = max(child_feasibilities)
                        
                        self.update_attack_node_feasibility(node.id, node.feasibility)
            else:
                node.feasibility = None
                self.update_attack_node_feasibility(node.id, node.feasibility)

            return node.feasibility

        if attack_tree.root:
            return calculate_node_feasibility(attack_tree.root)
        else:
            print("No root node found in the attack tree.")
            return None
        

    def compute_initial_guess(self, time_data, value_data=None, current_time=0, current_value=None, min_value = 0.2, max_value=0.85, model_type="sigmoid", ):
        
        if time_data is not None:
            t_min = np.min(time_data)
            t_max = np.max(time_data)
        else:
            t_min, t_max = 0, 1,

        if value_data is not None:
            v_min = np.min(value_data)
            v_max = np.max(value_data)
        else:
            v_min, v_max = 0, 1,

        if model_type == "linear":
            a = 1e-10 
            b = 0.2 
            return [a, b]

        elif model_type == "sigmoid":
            b2 = (v_max - v_min) / (max_value - min_value)
            b2 = max(0.5, min(b2, 1.2))


            time_span = max(time_data) - min(time_data)
            b0 = -2.0 / max(time_span, 1e-6)

            mid_value = (v_min + v_max) / 2
            idx = np.argmin(np.abs(value_data - mid_value))
            b1 = time_data[idx]
            
            return [b0, b1, b2]

        elif model_type == "polynomial":
            return np.polyfit(time_data, value_data, deg=2).tolist() 

        elif model_type == "logarithmic":
            return [0.5,0.5]
        elif model_type == "gompertz":  
            a = v_max
            b = 10.0
            c = 0.01
            return [a, b, c]

        elif model_type == "weibull":
            a = 1.0
            b = 0.7
            c = 1 - b * t_min
            return [a, b, c] 
        else:
            raise ValueError(f"Unsupported model type: {model_type}")
    
    def compute_sigma(self, time_data, value_data, current_time, min_y=None, consideration_range=None):

        kernel_size = max(1, int(len(time_data) * 0.04))
        kernel = np.ones(kernel_size) / kernel_size

        y_avg = np.convolve(value_data, kernel, mode='same')
        x_avg = np.linspace(np.min(time_data), np.max(time_data), len(y_avg))
        MIN_Y = 0.9 if min_y is None else float(min_y)
        CONSIDERATION_RANGE = 30 if consideration_range is None else float(consideration_range)


        time_data = np.array(time_data, dtype=float)
        max_time = np.max(time_data)
        threshold_time = max_time - CONSIDERATION_RANGE

        sigma = np.where(
            x_avg <= threshold_time,
            MIN_Y,
            ((1.0 - MIN_Y) * (time_data - threshold_time) / CONSIDERATION_RANGE) + MIN_Y
        )

        sigma = np.where(time_data == 0, 1.0, sigma) 

        sigma = np.clip(sigma, 0.01, None)

        return sigma

    def sigmoid_func(self, x, b0, b1,b2, key= None, min_value=0.2, max_value=0.85): 
        L = max_value - min_value 
        return min_value + ((L * b2)/ (1 + np.exp(b0 * (x))))

    def exponential_func(self, x, a, b, c, key = None):
        return a * np.exp(b * x) + c

    def weibull_func(self,x, a, b, c, key = None):
        return a * (1 - np.exp(- (x / b) ** c))

    def polynomial_func(self, x, a, b, c, key = None):
        return a * x**2 + b * x + c

    def linear_func(self, x, a, b, key = None):
        a = 0.001
        return a * x + b

    def logarithmic_func(self, x, a, b, key = None):
        return a * np.log(x) + b
    
    def gompertz_func(self, x, a, b, c, key = None):
        return a * np.exp(-np.exp(-c * (x - b)))


    def fit_regression_model(self, model_name, time_data, value_data, current_time, min_y, consideration_range, bounds, current_value, key):
        if model_name in ['logarithmic', 'weibull']:
            min_positive = np.min(time_data[time_data > 0]) if np.any(time_data > 0) else 1.0
            shift = abs(np.min(time_data)) + min_positive / 1000
            time_data = time_data + shift 
            
        min_bound, max_bound = float(bounds[0]), float(bounds[1])
        p0 = self.compute_initial_guess(np.asarray(time_data), np.asarray(value_data), current_time=current_time, current_value=current_value, min_value = min_bound, max_value=max_bound, model_type=model_name)
        self.sigma = self.compute_sigma(time_data, value_data, current_time, min_y, consideration_range)

        model_name = model_name.lower()

        if model_name == 'sigmoid':
            func = partial(self.sigmoid_func, key=key, min_value=min_bound, max_value=max_bound)
        elif model_name == 'exponential':
            func = partial(self.exponential_func)
        elif model_name == 'weibull':
            func = partial(self.weibull_func)
        elif model_name == 'polynomial':
            func = partial(self.polynomial_func)
        elif model_name == 'linear':
            func = partial(self.linear_func)
        elif model_name == 'logarithmic':
            func = partial(self.logarithmic_func)
        elif model_name == 'gompertz':
            func = partial(self.gompertz_func)
        else:
            raise ValueError(f"Unknown regression model: {model_name}")
        
        try:
            params, _ = curve_fit(func, time_data, value_data, p0=p0, sigma=self.sigma, maxfev=5000000)
            return params
        except:
            print('Error!')

    def predict_regression_value(self, model_name, x, bounds, current_value, params):
        model_name = model_name.lower()

        min_bound, max_bound = float(bounds[0]), float(bounds[1])
        if model_name == 'sigmoid':
            return self.sigmoid_func(x, *params, min_value=min_bound, max_value=max_bound)
        elif model_name == 'exponential':
            return self.exponential_func(x, *params)
        elif model_name == 'weibull':
            return self.weibull_func(x, *params)
        elif model_name == 'polynomial':
            return self.polynomial_func(x, *params)
        elif model_name == 'linear':
            return self.linear_func(x, *params)
        elif model_name == 'logarithmic':
            return self.logarithmic_func(x, *params)
        elif model_name == 'gompertz':
            return self.gompertz_func(x, *params)
        else:
            raise ValueError(f"Unknown regression model: {model_name}")
 
    def feasibility_rating_and_aging_determination(self, elapsed_time, model_name='sigmoid', update=False, min_y=None, consideration_range = None):

        def clamp(value, min_val, max_val):
            return max(min(value, max_val), min_val)

        av_bounds = (0.2, 0.85)
        ac_bounds = (0.44, 0.77)
        pr_bounds = (0.27, 0.85)
        ui_bounds = (0.2, 0.85)

        def update_node_feasibility(node, update, current_time, min_y, consideration_range, is_root=False):
            if node.children or not node.children:

                for metric, bounds in zip(
                    ['av', 'ac', 'pr', 'ui'],
                    [av_bounds, ac_bounds, pr_bounds, ui_bounds]
                ):
                    history_attr = f"{metric}_history"
                    current_value = getattr(node, metric)
                    if hasattr(node, history_attr):
                        value_data, time_data = zip(*getattr(node, history_attr))

                        cache_key = f"{metric}_{model_name}"
                        if update:

                            params = self.fit_regression_model(
                                model_name,
                                np.array(time_data),
                                np.array(value_data),
                                current_time,
                                min_y,
                                consideration_range,
                                bounds,
                                current_value,
                                key=metric
                            )
                            node.fit_params[cache_key] = params
                        else:
                            params = node.fit_params.get(cache_key)
                            if params is None:
                                params = self.fit_regression_model(
                                    model_name,
                                    np.array(time_data),
                                    np.array(value_data),
                                    current_time,
                                    min_y,
                                    consideration_range,
                                    bounds,
                                    current_value,
                                    key=metric
                                )
                                node.fit_params[cache_key] = params


                        new_value = self.predict_regression_value(
                            model_name,
                            elapsed_time,
                            bounds,
                            current_value,
                            params
                        )

                        new_value = clamp(new_value, *bounds)
                        
                        setattr(node, metric, new_value)

                node.calc_feasibility()

            if node.children:
                for child in node.children:
                    update_node_feasibility(child, update, current_time, min_y, consideration_range, False)

        if self.root:
            update_node_feasibility(self.root, update, elapsed_time, min_y, consideration_range, True)
        else:
            print("No root node found.")  

    def enhance_security(self, elapsed_time):

        def update_node_metrics(node,elapsed_time):

            node.av = 0.2
            node.ac = 0.35
            node.pr = 0.27
            node.ui = 0.2
            
            self.update_attack_step_feasibility(node.id, node.feasibility)

            for child in node.children:
                if child:
                    update_node_metrics(child, elapsed_time)

        if self.root:
            update_node_metrics(self.root, elapsed_time)
        else:
            print("No root node found in the attack tree.")

    def update_feasibility(self, attack_path, elapsed_time):
        visited = set()

        def update_parents(node):
            if node.id in visited:
                return
            visited.add(node.id)

            child_feasibilities = [self.nodes[child.id].feasibility for child in node.children if child.id in self.nodes]

            if node.gate == "AND":
                av_objects = [self.nodes[child.id].av for child in node.children if hasattr(self.nodes[child.id], 'av')]
                ac_objects = [self.nodes[child.id].ac for child in node.children if hasattr(self.nodes[child.id], 'ac')]
                pr_objects = [self.nodes[child.id].pr for child in node.children if hasattr(self.nodes[child.id], 'pr')]
                ui_objects = [self.nodes[child.id].ui for child in node.children if hasattr(self.nodes[child.id], 'ui')]

                node.av = max(av_objects) if av_objects else -1
                node.ac = max(ac_objects) if ac_objects else -1
                node.pr = max(pr_objects) if pr_objects else -1
                node.ui = max(ui_objects) if ui_objects else -1

                node.feasibility = node.calc_feasibility()

            elif node.gate == "OR":
                if child_feasibilities:
                    max_index = child_feasibilities.index(max(child_feasibilities))
                    max_child = node.children[max_index]

                    node.av = self.nodes[max_child.id].av
                    node.ac = self.nodes[max_child.id].ac
                    node.pr = self.nodes[max_child.id].pr
                    node.ui = self.nodes[max_child.id].ui

                    node.feasibility = max(child_feasibilities)

            node.update_histories(node.av, node.ac, node.pr, node.ui, elapsed_time)

            if node.parent and node.parent in self.nodes:
                update_parents(self.nodes[node.parent])

        for attack_step in attack_path.attack_steps:
            if attack_step.id in self.nodes:
                node = self.nodes[attack_step.id]
                if attack_step.av >= 0 and attack_step.ac >= 0 and attack_step.pr >= 0 and attack_step.ui >= 0:
                    node.av = attack_step.av
                    node.ac = attack_step.ac
                    node.pr = attack_step.pr
                    node.ui = attack_step.ui    
                    node.feasibility = node.calc_feasibility()
                    node.feasibility_history.append((node.feasibility, elapsed_time))
                    self.update_attack_node_feasibility(node.id, node.feasibility)  
                    if node.parent in self.nodes:
                        update_parents(self.nodes[node.parent])
            else:
                print(f"Node {attack_step.id} not found in the attack tree.")

    def augment_attack_tree_with_path(self, attack_path):
        previous_node = None
        for attack_step in attack_path.attack_steps:
            if attack_step.id not in self.nodes:
                new_node = AttackNode(id=attack_step.id, description=attack_step.description)
                
                has_cvss = all([
                    hasattr(attack_step, attr) and getattr(attack_step, attr) is not None and getattr(attack_step, attr) >= 0
                    for attr in ['av', 'ac', 'pr', 'ui']
                ])

                if has_cvss:
                    new_node.type = "leaf"
                    new_node.parent = previous_node.id if previous_node else None
                    new_node.children = [] 

                    if new_node.parent:
                        parent_node = self.nodes.get(new_node.parent)
                        if parent_node and all(child.id != new_node.id for child in parent_node.children):
                            parent_node.children.append(new_node)

                else:
                    new_node.children = []
                    if previous_node:
                        new_node.type = "intermediate"
                        new_node.parent = previous_node.id
                        
                        parent_node = self.nodes.get(new_node.parent)
                        if parent_node and all(child.id != new_node.id for child in parent_node.children):
                            parent_node.children.append(new_node)
                    else:
                        new_node.type = "root"
                        new_node.parent = None
                
                self.nodes[new_node.id] = new_node
            
            previous_node = attack_step
        self.reorder_nodes()

    def hierarchical_key(self, id_str):
        return tuple(int(part) for part in id_str.split('.'))

    def reorder_nodes(self):
        sorted_items = sorted(self.nodes.items(), key=lambda item: self.hierarchical_key(item[0]))
        self.nodes = dict(sorted_items)