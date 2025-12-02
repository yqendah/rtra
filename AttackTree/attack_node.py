from AttackTree.CVSS import Metric

def clamp(value, min_val, max_val):
    return max(min(value, max_val), min_val)


class AttackNode:
    def __init__(self, id, node_type=None, name=None, description=None, feasibility=None, gate=None, av = float(Metric.AttackVector.Physical.value), ac = float(Metric.AttackComplexity.High.value), 
                 pr = float(Metric.PrivilegeRequired.High.value), ui = Metric.UserInteraction.Required.value, parent=None, feasibility_history=None, av_history=None, ac_history=None,
                 pr_history=None, ui_history=None):
        self.id = id
        self.node_type = node_type
        self.name = name
        self.description = description
        self.feasibility = feasibility
        self.gate = gate
        self.av = av
        self.ac = ac
        self.pr = pr
        self.ui = ui
        self.parent = parent
        self.children = []
        self.feasibility_history = feasibility_history if feasibility_history is not None else []
        self.av_history = av_history if av_history is not None else []
        self.ac_history = ac_history if ac_history is not None else []
        self.pr_history = pr_history if pr_history is not None else []
        self.ui_history = ui_history if ui_history is not None else []
        self.fit_params = {}

    def add_child(self, child_node):
        self.children.append(child_node)
    
    def update_histories(self, av, ac, pr, ui, time=0):
        self.av_history.append((av, time))
        self.ac_history.append((ac, time))
        self.pr_history.append((pr, time))
        self.ui_history.append((ui, time))
        self.feasibility_history.append((self.calc_feasibility(), time))
    
   
    
    def calc_feasibility(self, av, ac, pr, ui) -> float:
        self.feasibility =  8.22 * (av) * (ac) * (pr) * (ui)
        clamp(self.feasibility, 0, 3.8)
        return self.feasibility


    def calc_feasibility(self) -> float:
        self.feasibility =  8.22 * (self.av) * (self.ac) * (self.pr) * (self.ui)
        clamp(self.feasibility, 0, 3.8)
        return self.feasibility
    
    def __str__(self) -> str:
        return self.name + f"(AV: {self.av} AC: {self.ac} PR: {self.pr} UI: {self.ui})"
