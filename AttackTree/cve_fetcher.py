import requests
from datetime import datetime
from itertools import combinations
import time
from datetime import datetime
from dateutil.relativedelta import relativedelta
from AttackTree.CVSS import Metric


class CVEFetcher:
    def __init__(self, base_url, headers, keywords, start_date=None, end_date=None, use_exact_match=False):
        if start_date != None:
             self.base_url = (
            f"{base_url}?"
            f"pubStartDate={start_date}&"
            f"pubEndDate={end_date}"
        )
        else:
            self.base_url = base_url
        self.headers = headers
        self.keywords = [kw.lower() for kw in keywords]
        self.use_exact_match = use_exact_match

    def fetch_cves(self, max_results=4):
        print(self.base_url)
        seen_ids = set()
        seen_feasibilities = set()
        all_results = []

        keyword_sets = []
        max_keywords = min(len(self.keywords), 5)
        for r in range(max_keywords, 0, -1):
            keyword_sets.extend(list(combinations(self.keywords, r)))

        for keyword_group in keyword_sets:
            query = " ".join(keyword_group)
            params = {
                "keywordSearch": query,
                "resultsPerPage": 500,
                "startIndex": 0
            }

            if self.use_exact_match:
                params["keywordExactMatch"] = "true"

            try:
                response = requests.get(self.base_url, headers=self.headers, params=params)
                if response.status_code == 403:
                    print("[!] API rate limit hit. Waiting 10s...")
                    time.sleep(10)
                    continue
                response.raise_for_status()
                data = response.json()
            except Exception as e:
                print(f"[!] Error during request: {e}")
                continue

            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id")
                if not cve_id or cve_id in seen_ids:
                    continue
                seen_ids.add(cve_id)

                metrics = cve.get("metrics", {})
                cvss = None
                for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                    if version in metrics:
                        try:
                            cvss = metrics[version][0]["cvssData"]
                            break
                        except (IndexError, KeyError):
                            continue
                if not cvss:
                    continue

                try:
                    if version == "cvssMetricV2":
                        av = float(Metric.AttackVector.from_str(cvss["accessVector"].lower()).value)
                        ac = float(Metric.AccessComplexity.from_str(cvss["accessComplexity"].lower()).value)
                        pr = 0.27  # default fallback for v2
                        ui = 0.62
                    else:
                        av = float(Metric.AttackVector.from_str(cvss["attackVector"].lower()).value)
                        ac = float(Metric.AttackComplexity.from_str(cvss["attackComplexity"].lower()).value)
                        pr = float(Metric.PrivilegeRequired.from_str(cvss["privilegesRequired"].lower()).value)
                        ui = float(Metric.UserInteraction.from_str(cvss["userInteraction"].lower()).value)

                    feasibility = round(8.22 * av * ac * pr * ui, 4)
                except Exception as parse_error:
                    print(f"[!] Skipping CVE {cve_id} due to parsing error: {parse_error}")
                    continue

                if feasibility in seen_feasibilities:
                    continue
                seen_feasibilities.add(feasibility)

                desc = cve.get("descriptions", [{}])[0].get("value", "").lower()
                match_count = sum(1 for kw in keyword_group if kw in desc)

                all_results.append((cve_id, {
                    "cve": cve,
                    "match_count": match_count,
                    "feasibility": feasibility
                }))

                if len(all_results) >= max_results:
                    return sorted(all_results, key=lambda x: x[1]["feasibility"])

            if len(all_results) >= max_results:
                return sorted(all_results, key=lambda x: x[1]["feasibility"])

        return sorted(all_results, key=lambda x: x[1]["feasibility"])

            
