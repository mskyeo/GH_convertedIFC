import os
import sys
import threading
import pandas as pd
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

import ifcopenshell
import ifcopenshell.util.element as element_util
import ifcopenshell.util.unit as unit_util


# ==========================================
# CORE DFS AUDIT ENGINE & RISK SCORING
# ==========================================

def load_ifc_model(file_path):
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Specified IFC file not found: {file_path}")
    return ifcopenshell.open(file_path)


def get_length_conversion_factor(model):
    try:
        length_unit = unit_util.get_unit(model, "LENGTHUNIT")
        if length_unit and hasattr(length_unit, "Prefix"):
            prefix = length_unit.Prefix
            if prefix == "MILLI":
                return 1.0
            elif prefix == "CENTI":
                return 10.0
            elif prefix == "DECI":
                return 100.0
        return 1000.0  # Standard IFC SI length unit is meters (m)
    except Exception:
        return 1000.0


def get_property(element, pset_name, property_name):
    try:
        psets = element_util.get_psets(element)
        if pset_name in psets and property_name in psets[pset_name]:
            return psets[pset_name][property_name]

        for pset in psets.values():
            if isinstance(pset, dict) and property_name in pset:
                return pset[property_name]

        if hasattr(element, property_name):
            return getattr(element, property_name)
    except Exception:
        pass
    return None


def calculate_risk_priority(rule_id, severity, likelihood, exposure_multiplier):
    """Computes Risk Priority Number (RPN) and assigns automated priority tier."""
    base_score = severity * likelihood
    final_score = base_score * exposure_multiplier
    if final_score >= 12:
        tier = "Critical (Red)"
    elif final_score >= 8:
        tier = "High (Orange)"
    elif final_score >= 4:
        tier = "Medium (Yellow)"
    else:
        tier = "Low (Green)"
    return round(final_score, 2), tier


def run_dfs_audit(ifc_input, source_file_name=""):
    if isinstance(ifc_input, str):
        model = load_ifc_model(ifc_input)
        if not source_file_name:
            source_file_name = os.path.basename(ifc_input)
    else:
        model = ifc_input

    unit_factor = get_length_conversion_factor(model)
    violations = []

    def record_violation(rule_id, topic, entity, issue, expected, actual, severity=3, likelihood=3, exposure=1.0):
        rpn, tier = calculate_risk_priority(rule_id, severity, likelihood, exposure)
        violations.append({
            "IFC File Name": source_file_name,
            "Master Rule ID": rule_id,
            "Family / Topic": topic,
            "IFC Entity": entity.is_a(),
            "GlobalID": entity.GlobalId,
            "Name": getattr(entity, "Name", "Unnamed") or "Unnamed",
            "Violation Details": issue,
            "Required Criteria": expected,
            "Actual Value": str(actual),
            "Severity": severity,
            "Likelihood": likelihood,
            "Exposure": exposure,
            "Risk Score (RPN)": rpn,
            "Priority Tier": tier
        })

    def normalize_mm(val):
        if val is None:
            return None
        try:
            return float(val) * unit_factor
        except (ValueError, TypeError):
            return None

    # MR-46 & MR-47: Guardrail & Parapet Height Protection (Severity: 4, Likelihood: 3, Exposure: 1.2)
    for railing in model.by_type("IfcRailing"):
        height = normalize_mm(get_property(railing, "Pset_RailingCommon", "Height"))
        if height is not None and height < 1100:
            record_violation("MR-46/MR-47", "Edge Protection", railing,
                             "Guardrail height is below regulatory minimum",
                             ">= 1100 mm", f"{height:.1f} mm", severity=4, likelihood=3, exposure=1.2)

    for wall in model.by_type("IfcWall"):
        height = normalize_mm(get_property(wall, "Pset_WallCommon", "Height"))
        is_external = get_property(wall, "Pset_WallCommon", "IsExternal")
        if height is not None and height < 1100 and is_external:
            record_violation("MR-47", "Edge Protection", wall,
                             "External low-level wall parapet height is below required safety threshold",
                             ">= 1100 mm", f"{height:.1f} mm", severity=4, likelihood=3, exposure=1.2)

    # MR-48: Fragile Roof Surface Fall Protection (Severity: 4, Likelihood: 2, Exposure: 1.0)
    for roof in model.by_type("IfcRoof"):
        is_fragile = get_property(roof, "Pset_RoofCommon", "IsFragile")
        if is_fragile is True:
            record_violation("MR-48", "Fragile Roof Surface", roof,
                             "Fragile roof surface identified without fall mitigation mesh/guard",
                             "IsFragile = False", "True", severity=4, likelihood=2, exposure=1.0)

    # MR-49: Floor Openings & Shaft Voids (Severity: 4, Likelihood: 4, Exposure: 1.5)
    for opening in model.by_type("IfcOpeningElement"):
        is_covered = get_property(opening, "Pset_OpeningElementCommon", "IsCovered")
        if is_covered is False or is_covered is None:
            record_violation("MR-49", "Floor Opening Protection", opening,
                             "Unprotected floor opening or riser void detected",
                             "IsCovered = True", f"{is_covered}", severity=4, likelihood=4, exposure=1.5)

    # MR-50: Floor Access Hatch Safety Grid (Severity: 3, Likelihood: 3, Exposure: 1.1)
    for door in model.by_type("IfcDoor"):
        predefined = getattr(door, "PredefinedType", "")
        if predefined == "USERDEFINED" or "Hatch" in (getattr(door, "Name", "") or ""):
            has_grid = get_property(door, "Pset_DoorCommon", "HasSafetyGrid")
            if not has_grid:
                record_violation("MR-50", "Floor Opening Protection", door,
                                 "Access hatch lacks required hinged fall-protection grid",
                                 "HasSafetyGrid = True", f"{has_grid}", severity=3, likelihood=3, exposure=1.1)

    # MR-51: Stairway Riser Height & Tread Width Ergonomics (Severity: 3, Likelihood: 3, Exposure: 1.2)
    for stair_flight in model.by_type("IfcStairFlight"):
        riser = normalize_mm(get_property(stair_flight, "Pset_StairFlightCommon", "RiserHeight"))
        tread = normalize_mm(get_property(stair_flight, "Pset_StairFlightCommon", "TreadLength"))
        if riser and riser > 175:
            record_violation("MR-51", "Stairway Ergonomics", stair_flight,
                             "Stair flight riser height exceeds ergonomic safety maximum",
                             "RiserHeight <= 175 mm", f"{riser:.1f} mm", severity=3, likelihood=3, exposure=1.2)
        if tread and tread < 275:
            record_violation("MR-51", "Stairway Ergonomics", stair_flight,
                             "Stair flight tread length is below minimum safety requirement",
                             "TreadLength >= 275 mm", f"{tread:.1f} mm", severity=3, likelihood=3, exposure=1.2)

    # MR-52: Stairway Handrail Height & Continuity (Severity: 3, Likelihood: 3, Exposure: 1.2)
    for railing in model.by_type("IfcRailing"):
        predefined = getattr(railing, "PredefinedType", "")
        if predefined == "HANDRAIL":
            height = normalize_mm(get_property(railing, "Pset_RailingCommon", "Height"))
            is_cont = get_property(railing, "Pset_RailingCommon", "IsContinuous")
            if height and not (900 <= height <= 1000):
                record_violation("MR-52", "Stairway Edge Protection", railing,
                                 "Stair handrail height outside statutory range (900-1000 mm)",
                                 "900 mm <= Height <= 1000 mm", f"{height:.1f} mm", severity=3, likelihood=3, exposure=1.2)
            if is_cont is False:
                record_violation("MR-52", "Stairway Edge Protection", railing,
                                 "Stair handrail is non-continuous along the flight",
                                 "IsContinuous = True", "False", severity=3, likelihood=3, exposure=1.2)

    # MR-53: Stairway Anti-Slip Surface Safety (Severity: 2, Likelihood: 3, Exposure: 1.2)
    for stair_flight in model.by_type("IfcStairFlight"):
        nosing = get_property(stair_flight, "Pset_StairFlightCommon", "NosingType")
        if not nosing or "AntiSlip" not in str(nosing):
            record_violation("MR-53", "Stairway Surface Safety", stair_flight,
                             "Stair flight tread missing high-contrast anti-slip nosing",
                             "NosingType containing 'AntiSlip'", f"{nosing}", severity=2, likelihood=3, exposure=1.2)

    # MR-54: Stairway Overhead Vertical Clearance (Severity: 3, Likelihood: 2, Exposure: 1.0)
    for stair_flight in model.by_type("IfcStairFlight"):
        headroom = normalize_mm(getattr(stair_flight, "VerticalClearance", None) or 
                                get_property(stair_flight, "Pset_StairFlightCommon", "Headroom"))
        if headroom and headroom < 2000:
            record_violation("MR-54", "Stair Overhead Clearance", stair_flight,
                             "Insufficient stair pitch-line headroom clear height",
                             "VerticalClearance >= 2000 mm", f"{headroom:.1f} mm", severity=3, likelihood=2, exposure=1.0)

    # MR-55: Walkway & Flooring Slip Resistance Rating (Severity: 2, Likelihood: 3, Exposure: 1.1)
    for covering in model.by_type("IfcCovering"):
        predefined = getattr(covering, "PredefinedType", "")
        if predefined == "FLOORING":
            slip_rating = get_property(covering, "Pset_CoveringCommon", "SlipResistance")
            if not slip_rating or slip_rating in ["Low", "Unrated", "P1", "P2"]:
                record_violation("MR-55", "Walkway & Flooring Safety", covering,
                                 "Flooring slip resistance classification is inadequate",
                                 "PTV >= 36 / Class P3+", f"{slip_rating}", severity=2, likelihood=3, exposure=1.1)

    # MR-56 & MR-61: Headroom Clearance in Passages / Soffits (Severity: 3, Likelihood: 2, Exposure: 1.2)
    for beam in model.by_type("IfcBeam"):
        clearance = normalize_mm(get_property(beam, "Pset_BeamCommon", "ClearanceHeight"))
        if clearance and clearance < 2100:
            record_violation("MR-56/MR-61", "Headroom Clearance", beam,
                             "Beam soffit clear height below threshold along circulation route",
                             "ClearanceHeight >= 2100 mm", f"{clearance:.1f} mm", severity=3, likelihood=2, exposure=1.2)

    # MR-57: Circulation Route Width (Severity: 2, Likelihood: 2, Exposure: 1.2)
    for space in model.by_type("IfcSpace"):
        space_name = getattr(space, "Name", "") or ""
        if any(k in space_name for k in ["Corridor", "Egress", "Passage"]):
            clear_width = normalize_mm(get_property(space, "Pset_SpaceCommon", "ClearWidth"))
            if clear_width and clear_width < 1200:
                record_violation("MR-57", "Circulation Route Clearance", space,
                                 "Corridor/passage width below minimum required clearance",
                                 "ClearWidth >= 1200 mm", f"{clear_width:.1f} mm", severity=2, likelihood=2, exposure=1.2)

    df = pd.DataFrame(violations)
    if not df.empty:
        # Sort descending by Risk Score (RPN) to prioritize critical interventions
        df = df.sort_values(by="Risk Score (RPN)", ascending=False).reset_index(drop=True)
    return df


# ==========================================
# TKINTER GRAPHICAL USER INTERFACE
# ==========================================

class DfsAuditApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Prioritized Design-for-Safety (DfS) IFC Audit Tool")
        self.root.geometry("1280x720")
        self.root.minsize(1000, 550)

        self.selected_files = []
        self.results_df = pd.DataFrame()

        self._setup_styles()
        self._build_ui()

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Header.TLabel", font=("Segoe UI", 14, "bold"))
        style.configure("Status.TLabel", font=("Segoe UI", 9, "italic"))
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))

    def _build_ui(self):
        # Top Frame: File Selection & Actions
        top_frame = ttk.LabelFrame(self.root, text=" Target IFC Files ", padding=10)
        top_frame.pack(fill=tk.X, padx=12, pady=8)

        self.btn_select = ttk.Button(top_frame, text="Browse IFC Files...", command=self.select_files)
        self.btn_select.pack(side=tk.LEFT, padx=(0, 8))

        self.lbl_files = ttk.Label(top_frame, text="No files selected", anchor="w")
        self.lbl_files.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)

        self.btn_run = ttk.Button(top_frame, text="Run Prioritized Audit", style="Accent.TButton",
                                  command=self.start_audit_thread, state=tk.DISABLED)
        self.btn_run.pack(side=tk.RIGHT, padx=5)

        # Middle Frame: Results Table
        mid_frame = ttk.LabelFrame(self.root, text=" Prioritized Audit Findings (Sorted by Risk Score RPN Descending) ", padding=10)
        mid_frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=5)

        columns = (
            "IFC File Name", "Master Rule ID", "Family / Topic", "IFC Entity", 
            "GlobalID", "Name", "Violation Details", "Required Criteria", "Actual Value",
            "Severity", "Likelihood", "Exposure", "Risk Score (RPN)", "Priority Tier"
        )
        
        self.tree = ttk.Treeview(mid_frame, columns=columns, show="headings", selectmode="extended")
        
        col_widths = {
            "IFC File Name": 120, "Master Rule ID": 100, "Family / Topic": 130, 
            "IFC Entity": 100, "GlobalID": 140, "Name": 110, 
            "Violation Details": 200, "Required Criteria": 110, "Actual Value": 90,
            "Severity": 65, "Likelihood": 70, "Exposure": 70, "Risk Score (RPNul)": 90, "Priority Tier": 110
        }

        for col in columns:
            self.tree.heading(col, text=col, command=lambda _col=col: self._sort_column(_col, False))
            w = col_widths.get(col, 100)
            if col == "Risk Score (RPN)":
                w = 110
            self.tree.column(col, width=w, anchor="w")

        v_scroll = ttk.Scrollbar(mid_frame, orient=tk.VERTICAL, command=self.tree.yview)
        h_scroll = ttk.Scrollbar(mid_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)

        v_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        h_scroll.pack(side=tk.BOTTOM, fill=tk.X)
        self.tree.pack(fill=tk.BOTH, expand=True)

        # Bottom Frame: Status Bar & Export
        bottom_frame = ttk.Frame(self.root, padding=10)
        bottom_frame.pack(fill=tk.X, padx=12, pady=(0, 8))

        self.lbl_status = ttk.Label(bottom_frame, text="Ready", style="Status.TLabel")
        self.lbl_status.pack(side=tk.LEFT)

        self.progress = ttk.Progressbar(bottom_frame, mode="indeterminate", length=180)

        self.btn_export_csv = ttk.Button(bottom_frame, text="Export CSV", command=lambda: self.export_results("csv"), state=tk.DISABLED)
        self.btn_export_csv.pack(side=tk.RIGHT, padx=4)

        self.btn_export_excel = ttk.Button(bottom_frame, text="Export Excel", command=lambda: self.export_results("excel"), state=tk.DISABLED)
        self.btn_export_excel.pack(side=tk.RIGHT, padx=4)

    def select_files(self):
        paths = filedialog.askopenfilenames(
            title="Select IFC Files for Audit",
            filetypes=[("IFC Files", "*.ifc"), ("All Files", "*.*")]
        )
        if paths:
            self.selected_files = list(paths)
            file_names = [os.path.basename(p) for p in self.selected_files]
            display_str = ", ".join(file_names) if len(file_names) <= 3 else f"{len(file_names)} files selected ({file_names[0]}, ...)"
            self.lbl_files.config(text=display_str)
            self.btn_run.config(state=tk.NORMAL)

    def start_audit_thread(self):
        if not self.selected_files:
            return

        self.btn_run.config(state=tk.DISABLED)
        self.btn_select.config(state=tk.DISABLED)
        self.btn_export_excel.config(state=tk.DISABLED)
        self.btn_export_csv.config(state=tk.DISABLED)
        self.progress.pack(side=tk.LEFT, padx=15)
        self.progress.start(10)
        
        for item in self.tree.get_children():
            self.tree.delete(item)

        thread = threading.Thread(target=self._run_audit_process, daemon=True)
        thread.start()

    def _run_audit_process(self):
        all_dfs = []
        total = len(self.selected_files)

        for idx, file_path in enumerate(self.selected_files, start=1):
            file_name = os.path.basename(file_path)
            self.lbl_status.config(text=f"Auditing & Prioritizing [{idx}/{total}]: {file_name}...")
            try:
                df = run_dfs_audit(file_path, source_file_name=file_name)
                all_dfs.append(df)
            except Exception as err:
                messagebox.showerror("Audit Error", f"Failed to process '{file_name}':\n{str(err)}")

        if all_dfs:
            self.results_df = pd.concat(all_dfs, ignore_index=True)
            # Re-sort globally descending by Risk Score (RPN)
            if not self.results_df.empty and "Risk Score (RPN)" in self.results_df.columns:
                self.results_df = self.results_df.sort_values(by="Risk Score (RPN)", ascending=False).reset_index(drop=True)
        else:
            self.results_df = pd.DataFrame()

        self.root.after(0, self._audit_completed)

    def _audit_completed(self):
        self.progress.stop()
        self.progress.pack_forget()
        self.btn_run.config(state=tk.NORMAL)
        self.btn_select.config(state=tk.NORMAL)

        if not self.results_df.empty:
            for _, row in self.results_df.iterrows():
                self.tree.insert("", tk.END, values=list(row))
            self.lbl_status.config(text=f"Audit complete: {len(self.results_df)} prioritized violation(s) detected across {len(self.selected_files)} file(s).")
            self.btn_export_excel.config(state=tk.NORMAL)
            self.btn_export_csv.config(state=tk.NORMAL)
        else:
            self.lbl_status.config(text=f"Audit complete: Perfect compliance! No violations detected across {len(self.selected_files)} file(s).")

    def export_results(self, fmt):
        if self.results_df.empty:
            messagebox.showinfo("Export", "No violations to export.")
            return

        if self.selected_files:
            base_name = os.path.splitext(os.path.basename(self.selected_files[0]))[0]
            if len(self.selected_files) == 1:
                default_name = f"{base_name}_prioritized_dfs_audit"
            else:
                default_name = f"{base_name}_batch_prioritized_dfs_audit"
        else:
            default_name = "Prioritized_DfS_Audit_Report"

        if fmt == "excel":
            save_path = filedialog.asksaveasfilename(
                defaultextension=".xlsx",
                filetypes=[("Excel Workbook", "*.xlsx"), ("All Files", "*.*")],
                initialfile=f"{default_name}.xlsx"
            )
            if save_path:
                self.results_df.to_excel(save_path, index=False, sheet_name="Prioritized Violations")
                messagebox.showinfo("Export Successful", f"Saved prioritized Excel report to:\n{save_path}")

        elif fmt == "csv":
            save_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV File", "*.csv"), ("All Files", "*.*")],
                initialfile=f"{default_name}.csv"
            )
            if save_path:
                self.results_df.to_csv(save_path, index=False)
                messagebox.showinfo("Export Successful", f"Saved prioritized CSV report to:\n{save_path}")

    def _sort_column(self, col, reverse):
        l = [(self.tree.set(k, col), k) for k in self.tree.get_children("") if self.tree.set(k, col)]
        l.sort(reverse=reverse)
        for index, (val, k) in enumerate(l):
            self.tree.move(k, "", index)
        self.tree.heading(col, command=lambda: self._sort_column(col, not reverse))


if __name__ == "__main__":
    root = tk.Tk()
    app = DfsAuditApp(root)
    root.mainloop()