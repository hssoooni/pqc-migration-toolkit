import streamlit as st
import subprocess
import json
import os
import sys

st.set_page_config(page_title="PQC Migration Toolkit", page_icon="🛡️", layout="wide")

st.title("🛡️ Post-Quantum Cryptography Migration Toolkit")
st.markdown("Assess cryptographic assets, scan for classical algorithms, and test PQC readiness.")

st.sidebar.header("Navigation")
option = st.sidebar.radio("Choose a tool:", ["TLS PQC Checker", "AST Code Scanner", "PQC Benchmark", "Asset Inventory & Risk"])

# --- Tool 1: TLS PQC Checker ---
if option == "TLS PQC Checker":
    st.header("TLS Hybrid Key Exchange Checker")
    st.write("Check if a website supports Post-Quantum Hybrid Key Exchange (X25519MLKEM768).")
    
    domain = st.text_input("Enter domain (e.g., google.com):", "google.com")
    
    if st.button("Check PQC Support"):
        with st.spinner("Connecting to target..."):
            try:
                result = subprocess.run(
                    ["python", "scanner/tls_checker.py", domain],
                    capture_output=True, text=True, timeout=15
                )
                
                json_path = "reports/tls_scan_result.json"
                if os.path.exists(json_path):
                    with open(json_path, "r") as f:
                        data = json.load(f)
                    
                    if data.get("pqc_supported"):
                        st.success(f"✅ {domain} supports Post-Quantum Hybrid Key Exchange!")
                        st.info(f"Negotiated Group: {data.get('pqc_group')}")
                    else:
                        st.warning(f"⚠️ {domain} does not support known PQC groups.")
                    
                    st.json(data)
                else:
                    st.error("Result file not found.")
                    
            except Exception as e:
                st.error(f"Error running scan: {e}")

# --- Tool 2: AST Code Scanner ---
elif option == "AST Code Scanner":
    st.header("AST-Based Code Scanner")
    st.write("Scan a local directory for vulnerable algorithms using AST (no false positives from comments).")
    
    target_dir = st.text_input("Enter directory path:", "samples/")
    
    if st.button("Run AST Scan"):
        with st.spinner("Scanning directory..."):
            try:
                result = subprocess.run(
                    ["python", "scanner/scan_ast.py", target_dir],
                    capture_output=True, text=True
                )
                
                json_path = "reports/ast_scan_result.json"
                if os.path.exists(json_path):
                    st.success("Scan completed!")
                    with open(json_path, "r") as f:
                        findings = json.load(f)
                    
                    if findings:
                        st.dataframe(findings)  # Display as a table
                    else:
                        st.info("No classical cryptography found.")
                else:
                    st.error("Report file not found.")
                    
            except Exception as e:
                st.error(f"Error running scanner: {e}")

# --- Tool 3: PQC Benchmark ---
elif option == "PQC Benchmark":
    st.header("PQC Performance Benchmark")
    st.write("Measure the performance and size overhead of NIST PQC algorithms (100 iterations).")
    
    if st.button("Run Benchmark"):
        with st.spinner("Running 100 iterations... This may take a few seconds."):
            try:
                result = subprocess.run(
                    [sys.executable, "scanner/bench_framework.py"],
                    capture_output=True, text=True
                )
                
                json_path = "reports/bench_framework_result.json"
                if os.path.exists(json_path):
                    with open(json_path, "r") as f:
                        data = json.load(f)
                    
                    st.success("Benchmark completed successfully!")
                    
                    for algo_data in data:
                        st.subheader(f"Algorithm: {algo_data['algorithm']}")
                        
                        # Build a table for statistics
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
                        
                else:
                    st.error("Result file not found. Please check the script.")
                    
            except Exception as e:
                st.error(f"Error running benchmark: {e}")
# --- Tool 4: Asset Inventory & Risk Assessment ---
elif option == "Asset Inventory & Risk":
    st.header("Cryptographic Asset Inventory & Risk Assessment")
    st.write("Review all detected cryptographic assets and their risk levels.")
    
    if st.button("Load Inventory & Risk"):
        with st.spinner("Loading assets..."):
            try:
                # Run inventory and risk scripts
                subprocess.run([sys.executable, "scanner/asset_inventory.py"], capture_output=True)
                subprocess.run([sys.executable, "scanner/risk_assessment.py"], capture_output=True)
                
                risk_path = "reports/risk_assessment.json"
                if os.path.exists(risk_path):
                    with open(risk_path, "r") as f:
                        risk_data = json.load(f)
                    
                    st.success(f"Loaded {len(risk_data)} assets.")
                    st.dataframe(risk_data)
                    
                    # Show a colorful summary
                    st.subheader("Risk Summary")
                    
                    # Count risks
                    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
                    for asset in risk_data:
                        level = asset.get("risk_level", "UNKNOWN").upper()
                        if level in risk_counts:
                            risk_counts[level] += 1
                    
                    # Create a Plotly bar chart
                    import plotly.graph_objects as go
                    
                    colors = {
                        "CRITICAL": "#d62728",  # Red
                        "HIGH": "#ff7f0e",      # Orange
                        "MEDIUM": "#f1c40f",    # Yellow
                        "LOW": "#2ca02c"        # Green
                    }
                    
                    fig = go.Figure(data=[
                        go.Bar(
                            x=list(risk_counts.keys()),
                            y=list(risk_counts.values()),
                            marker_color=[colors[k] for k in risk_counts.keys()]
                        )
                    ])
                    
                    fig.update_layout(
                        title="Distribution of Cryptographic Risks",
                        xaxis_title="Risk Level",
                        yaxis_title="Number of Assets",
                        plot_bgcolor="rgba(0,0,0,0)",
                        paper_bgcolor="rgba(0,0,0,0)",
                        font=dict(color="white")
                    )
                    
                    st.plotly_chart(fig, use_container_width=True)               