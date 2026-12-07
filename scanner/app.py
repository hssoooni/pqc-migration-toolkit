import streamlit as st
import subprocess
import json
import os

st.set_page_config(page_title="PQC Migration Toolkit", page_icon="🛡️", layout="wide")

st.title("🛡️ Post-Quantum Cryptography Migration Toolkit")
st.markdown("Assess cryptographic assets, scan for classical algorithms, and test PQC readiness.")

st.sidebar.header("Navigation")
option = st.sidebar.radio("Choose a tool:", ["TLS PQC Checker", "AST Code Scanner", "PQC Benchmark"])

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
    st.write("Measure the performance and size overhead of NIST PQC algorithms.")
    
    if st.button("Run Benchmark"):
        with st.spinner("Running benchmarks (this may take a few seconds)..."):
            try:
                result = subprocess.run(
                    ["python", "scanner/pqc_direct.py"],
                    capture_output=True, text=True
                )
                
                # Parse the output (simple approach)
                st.success("Benchmark completed!")
                # Parse the output to extract the dictionary lines
                lines = result.stdout.strip().split('\n')
                table_data = []
                for line in lines:
                    if line.startswith("{") and "Algorithm" in line:
                        # Convert string representation to dict safely
                        import ast as python_ast
                        try:
                            data = python_ast.literal_eval(line)
                            table_data.append(data)
                        except:
                            pass
                
                if table_data:
                    st.dataframe(table_data)
                else:
                    st.text(result.stdout)
                
            except Exception as e:
                st.error(f"Error running benchmark: {e}")