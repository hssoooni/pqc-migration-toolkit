import streamlit as st
import subprocess
import json
import os
import sys
import time

st.set_page_config(page_title="PQC Migration Toolkit", page_icon="🛡️", layout="wide")

st.title("🛡️ Post-Quantum Cryptography Migration Toolkit")
st.markdown("Assess cryptographic assets, scan for classical algorithms, test PQC readiness, and plan migration.")

st.sidebar.header("Navigation")
option = st.sidebar.radio("Choose a tool:", [
    "TLS PQC Checker", 
    "AST Code Scanner", 
    "PQC Benchmark", 
    "Full Assessment", 
    "Migration Plan"
])

# --- Tool 1: TLS PQC Checker ---
if option == "TLS PQC Checker":
    st.header("TLS Hybrid Key Exchange Checker")
    st.write("Check if a website supports Post-Quantum Hybrid Key Exchange.")
    
    domain = st.text_input("Enter domain (e.g., google.com):", "google.com")
    
    if st.button("Check PQC Support"):
        with st.spinner("Connecting to target..."):
            try:
                res = subprocess.run([sys.executable, "scanner/tls_checker.py", domain], capture_output=True, text=True, timeout=20)
                if res.returncode != 0:
                    st.error("Scan failed. Check the code or network.")
                    st.text(res.stderr)
                else:
                    json_path = "reports/tls_scan_result.json"
                    if os.path.exists(json_path):
                        with open(json_path, "r") as f:
                            data = json.load(f)
                        
                        status = data.get("status")
                        if data.get("pqc_supported"):
                            st.success(f"✅ {domain} supports Post-Quantum Hybrid Key Exchange!")
                            st.info(f"Negotiated Group: {data.get('pqc_group')} ({data.get('group_type')})")
                        elif status == "DNS_ERROR":
                            st.error(f"❌ DNS Resolution failed for {domain}. Please check the domain name.")
                        elif status in ["NETWORK_ERROR", "TLS_CONNECTION_ERROR"]:
                            st.warning(f"⚠️ Could not connect to {domain}. Check your network or firewall.")
                        elif status == "OPENSSL_UNSUPPORTED":
                            st.error("❌ Your local OpenSSL version does not support these PQC groups. Please update OpenSSL.")
                        elif status == "OPENSSL_CAPABILITY_UNKNOWN":
                            st.warning("⚠️ Could not determine local OpenSSL capabilities for PQC groups.")
                        elif status == "TLS_HANDSHAKE_FAILED":
                            st.warning(f"⚠️ TLS handshake failed with {domain}. The server might not support these PQC groups or TLS 1.3.")
                        else:
                            st.warning(f"⚠️ {domain} does not negotiate PQC groups (Status: {status}).")
                        
                        st.json(data)
            except Exception as e:
                st.error(f"Error running scan: {e}")

# --- Tool 2: AST Code Scanner ---
elif option == "AST Code Scanner":
    st.header("AST-Based Code Scanner")
    st.write("Scan a local directory for vulnerable algorithms using AST.")
    
    target_dir = st.text_input("Enter directory path:", "samples/")
    
    if st.button("Run AST Scan"):
        with st.spinner("Scanning directory..."):
            try:
                res = subprocess.run([sys.executable, "scanner/scan_ast.py", target_dir], capture_output=True, text=True)
                if res.returncode != 0:
                    st.error("Scan failed.")
                    st.text(res.stderr)
                else:
                    json_path = "reports/ast_scan_result.json"
                    if os.path.exists(json_path):
                        with open(json_path, "r") as f:
                            data = json.load(f)
                            findings = data.get("findings", [])
                        st.success("Scan completed!")
                        if findings:
                            st.dataframe(findings)
                        else:
                            st.info("No classical cryptography found.")
            except Exception as e:
                st.error(f"Error running scanner: {e}")

# --- Tool 3: PQC Benchmark ---
elif option == "PQC Benchmark":
    st.header("PQC Performance Benchmark")
    st.write("Measure the performance and size overhead of NIST PQC algorithms (100 iterations).")
    
    if st.button("Run Benchmark"):
        with st.spinner("Running 100 iterations..."):
            try:
                res = subprocess.run([sys.executable, "scanner/bench_framework.py"], capture_output=True, text=True)
                if res.returncode != 0:
                    st.error("Benchmark failed. Check if 'cryptography' library supports PQC.")
                    st.text(res.stderr)
                else:
                    json_path = "reports/bench_framework_result.json"
                    if os.path.exists(json_path):
                        with open(json_path, "r") as f:
                            data = json.load(f)
                        st.success("Benchmark completed successfully!")
                        st.subheader("Environment Information")
                        st.json(data.get("environment", {}))
                        for algo_data in data.get("benchmarks", []):
                            st.subheader(f"Algorithm: {algo_data['algorithm']}")
                            table_rows = []
                            for op in ["keygen", "encap", "decap", "sign", "verify"]:
                                if op in algo_data:
                                    stats = algo_data[op]
                                    table_rows.append({
                                        "Operation": op.capitalize(),
                                        "Mean (ms)": stats["mean_ms"],
                                        "Median (ms)": stats["median_ms"],
                                        "P95 (ms)": stats["p95_ms"],
                                        "StdDev (ms)": stats["stddev_ms"]
                                    })
                            st.dataframe(table_rows)
                            st.info(f"Public Key Size: {algo_data['pubkey_size']} bytes")
            except Exception as e:
                st.error(f"Error running benchmark: {e}")

# --- Tool 4: Full Assessment ---
elif option == "Full Assessment":
    st.header("Full Cryptographic Assessment")
    st.write("Run all scans sequentially to ensure fresh data.")
    
    target_dir = st.text_input("Enter directory path:", "samples/")
    domain = st.text_input("Enter domain to test:", "google.com")
    
    if st.button("Run Full Assessment"):
        with st.spinner("Running full assessment (AST -> TLS -> Inventory -> Risk)..."):
            import uuid
            shared_run_id = str(uuid.uuid4())
            try:
                # Step 1: AST
                res_ast = subprocess.run([sys.executable, "scanner/scan_ast.py", target_dir, shared_run_id], capture_output=True, text=True)
                if res_ast.returncode != 0:
                    st.error("AST Scan failed."); st.text(res_ast.stderr); st.stop()

                # Step 2: TLS
                res_tls = subprocess.run([sys.executable, "scanner/tls_checker.py", domain, shared_run_id], capture_output=True, text=True)
                if res_tls.returncode != 0:
                    st.error("TLS Scan failed."); st.text(res_tls.stderr); st.stop()

                # Step 3: Inventory
                res_inv = subprocess.run([sys.executable, "scanner/asset_inventory.py"], capture_output=True, text=True)
                if res_inv.returncode != 0:
                    st.error("Inventory failed (Run ID mismatch?)."); st.text(res_inv.stdout + res_inv.stderr); st.stop()

                # Step 4: Risk
                res_risk = subprocess.run([sys.executable, "scanner/risk_assessment.py"], capture_output=True, text=True)
                if res_risk.returncode != 0:
                    st.error("Risk Assessment failed."); st.text(res_risk.stderr); st.stop()

                risk_path = "reports/risk_assessment.json"
                if os.path.exists(risk_path):
                    with open(risk_path, "r") as f:
                        risk_data_container = json.load(f)
                        risk_data = risk_data_container.get("assets", [])
                    
                    st.success(f"Assessment completed! Loaded {len(risk_data)} assets.")
                    
                    code_assets = [a for a in risk_data if a.get("type") == "Code"]
                    network_assets = [a for a in risk_data if a.get("type") == "Network"]
                    
                    if code_assets:
                        st.subheader("Code Assets")
                        st.dataframe(code_assets)
                    if network_assets:
                        st.subheader("Network Assets")
                        st.dataframe(network_assets)
                    
                    st.subheader("Risk Summary")
                    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
                    for asset in risk_data:
                        level = asset.get("risk_level", "UNKNOWN").upper()
                        if level in risk_counts:
                            risk_counts[level] += 1
                    
                    import plotly.graph_objects as go
                    colors = {"CRITICAL": "#d62728", "HIGH": "#ff7f0e", "MEDIUM": "#f1c40f", "LOW": "#2ca02c", "UNKNOWN": "#7f8c8d"}
                    
                    fig = go.Figure(data=[go.Bar(x=list(risk_counts.keys()), y=list(risk_counts.values()), marker_color=[colors[k] for k in risk_counts.keys()])])
                    fig.update_layout(title="Risk Distribution", plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)", font=dict(color="white"))
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.error("Risk assessment file not found.")
            except Exception as e:
                st.error(f"Error: {e}")

# --- Tool 5: Migration Plan ---
elif option == "Migration Plan":
    st.header("PQC Migration Plan")
    st.write("Generate a concrete migration plan based on the latest risk assessment.")
    
    if st.button("Generate Migration Plan"):
        with st.spinner("Generating plan..."):
            try:
                res = subprocess.run([sys.executable, "scanner/migration_planner.py"], capture_output=True, text=True)
                if res.returncode != 0:
                    st.error("Failed to generate plan.")
                    st.text(res.stderr)
                else:
                    plan_path = "reports/migration_plan.json"
                    if os.path.exists(plan_path):
                        with open(plan_path, "r") as f:
                            data = json.load(f)
                        
                        st.success("Migration Plan Generated!")
                        
                        plan_data = data.get("plan", [])
                        if plan_data:
                            st.dataframe(plan_data)
                        else:
                            st.info("No assets found to plan.")
            except Exception as e:
                st.error(f"Error: {e}")