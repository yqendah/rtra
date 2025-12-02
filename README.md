# Run Time Risk Assessment (RTRA) Framework

This repository contains the implementation of the risk assessment framework presented in the paper:

**"Adaptive Runtime Risk Assessment with Aging-Aware Feasibility for Safety-Critical Systems"**

The framework enables lifecycle-aware, continuous evaluation of cybersecurity risk using a model-based approach. It is centered around an **attack tree representation** and supports **both offline (Initial TARA Phase) and online (Runtime TARA Phase)**. The entire system is containerized using Docker for reproducibility and ease of deployment.

---
## Features

- Structured attack tree modeling
- Offline risk calculation using CVE and system metrics
- Online risk updating with:
	- Aging regression
	- Vulnerability spikes
	- Security mitigation effects
- Support for OpenXSAM serialization
- Visual output of attack trees and risk evolution
- Interactive runtime configuration of regression functions (default: sigmoid)

- Multiple regression models supported:

`sigmoid`, `linear`, `polynomial`, `logarithmic`, `gompertz`, `weibull`

---

## Quick Start

To execute the complete workflow within a Docker environment:
```bash

./build_and_run.sh

```
This will build the Docker image, start a container, and run the offline → online phases sequentially.

**Note:** To enable extraction of historical CVE data for each attack step in the offline phase, the `nvd_api_key` must be set in `Attack_tree/attack_tree.py`. This allows `offline_phase.py` to query the NVD and populate feasibility metrics based on historical vulnerabilities.


## Running Phases Individually

In addition to running the full workflow, it is also possible to execute the offline or online phases independently.

### Offline Phase
```bash

python3 offline_phase.py

```
- Parses the attack tree specifications.
- Queries CVEs from the NVD (using the configured nvd_api_key).
- Generates the initial OpenXSAM (.osam) file for each use case.

⚠️ Since this step involves extracting CVEs as the historical dataset for each attack step, it may take a considerable amount of time depending on the number of attack steps and the availability of NVD services.

### Online Phase
```bash

python3 online_phase.py

```
- Replays the serialized `.osam` models.
- Simulates the runtime feasibility aging process.
- Injects dynamic events such as vulnerability disclosures and application of security measures.

## Pre-Generated Results
For convenience, the `.osam` files generated from the offline phase for the provided use cases have already been pre-generated and stored under `Results/Initial_phase_results`.

This allows you to skip the time-consuming offline phase and directly run the online phase for testing and validation.


## Repository Structure

```plaintext
.
├── main.py # Entry point: executes offline → online phases
├── build_and_run.sh # Shell script for Docker build + run
├── AttackTree/ # Modules for modeling attack trees, nodes, paths
├── Risk/ # Risk calculation logic and supporting functions
├── Usecases/ # Serialized initial attack trees and risk values
│ ├── initial_attack_tree_<usecase>.osam
│ └── initial_risk_value_<usecase>.osam
├── threat_scenarios/ # Attack path files representing discovered vulnerabilities
│ ├── <usecase>_vuln1.txt
│ ├── <usecase>_vuln2.txt
│ └── ...
├── Results/ # Results from both the offline and the online phases
│ ├── Initial_phase_results/
│ └── Online_phase_results/

```

## Workflow

1. Offline Phase
	- Parse and construct the attack tree
	- Compute:
	- Impact values (SFOP method)
	- Feasibility values per attack step
	- Initial risk value
	- Export:
		- initial_attack_tree_<usecase>.osam
		- initial_risk_value_<usecase>.osam
2. Online Phase
	- Load serialized models from `Usecases/`
	- Select regression function interactively:
	- Default = sigmoid
	- Optionally run with all models
	- Apply real-time updates to feasibility using:
		- Aging regression function
		- Spikes due to new vulnerabilities (from `threat_scenarios/`)
		- Security mitigation factors
	- Continuously recalculate and log updated risk values over time
	- Export results to `Results/Online_phase_results/`:
		- Time series data (.txt)
		- Risk evolution plots (.pdf)

  

## Regression Models and Aging Determination

The framework supports multiple regression models for feasibility evolution. By default, the **sigmoid** function is applied, but alternative models may be selected.

  

### Configurable Sigma Parameters

During regression fitting, the system applies a weighted approach to emphasize recent data points while still considering historical values. This is handled inside `/AttackTree/attack_tree.py` in the compute_sigma function through two parameters:

```python

MIN_Y = 0.5  # Minimum influence (offline or old data)

CONSIDERATION_RANGE = 5  # Time window where recent points gain higher weight

```

- MIN_Y defines the baseline influence factor for older data points.

- CONSIDERATION_RANGE specifies the window (in time units) where recent measurements receive stronger weighting.

These parameters directly influence the calculation of sigma, which is passed into the regression model fitting. By default, they are set to 0.5 and 5, but users should adapt these values depending on their applied use cases, simulation intervals, and the stability of their input data. For example, a larger CONSIDERATION_RANGE smooths short-term fluctuations, while a smaller value makes the model more reactive to sudden changes.

  

## Use Cases and Threat Scenarios

### Usecases

- Contain the serialized initial attack tree and corresponding initial risk value for each scenario.
- These files serve as the baseline for runtime evaluation.

### Threat Scenarios

- Contain .txt files that describe attack paths representing discovered vulnerabilities.
- They are applied during the online phase at predefined time steps to simulate new vulnerabilities being discovered.

## Results

The framework outputs evaluation results in `Results/Online_phase_results/`:
- Plots (.pdf) showing risk evolution over time
- Text logs (.txt) with day-by-day risk values

Each file is labeled by:
- Use case
- Regression function used
- Run configuration (baseline, vuln_only, vuln_plus_measures)

  
## Important Notes

- `main.py` uses python3. If your environment uses a different version, adjust the ```subprocess.run(["python3", ...]) ``` calls accordingly.

- An NVD API key must be inserted in `AttackTree/attack_tree.py` for vulnerability data retrieval. You can obtain a key by registering on the NVD website.
  

## Experimental Notes

- Baseline Run → no vulnerabilities or security measures applied
- Vuln Only Run → vulnerabilities applied over time, no mitigation
- Vuln + Measures Run → both vulnerabilities and mitigation applied
- Interactive Regression → user can test alternative regression models
- Dockerized Setup → ensures reproducibility and ease of deployment