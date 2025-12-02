from AttackTree.CVSS import Metric

class AttackStep:
    def __init__(self, id, description, av = float(Metric.AttackVector.Physical.value), ac = float(Metric.AttackComplexity.High.value), 
                 pr = float(Metric.PrivilegeRequired.High.value), ui = Metric.UserInteraction.Required.value, parent=None):
        self.id = id
        self.description = description
        self.av = av
        self.ac = ac 
        self.ui = ui 
        self.pr = pr 
        self.feasibility = self.calc_feasibility()
    
     
    def calc_feasibility(self) -> float:
        self.feasibility =  8.22 * (self.av) * (self.ac) * (self.pr) * (self.ui)
        return self.feasibility