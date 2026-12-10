import ast
import re

class CryptoVisitor(ast.NodeVisitor):
    def __init__(self):
        self.findings = []
        self.current_file = ""
        self.aliases = {}
        self.var_origins = {}

    def visit_Import(self, node):
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        module = node.module
        for alias in node.names:
            full_name = f"{module}.{alias.name}" if module else alias.name
            self.aliases[alias.asname or alias.name] = full_name
        self.generic_visit(node)

    def visit_Assign(self, node):
        if isinstance(node.value, ast.Call):
            func_name = self._get_func_name(node.value.func)
            if func_name:
                root_name = func_name.split('.')[0]
                if root_name in self.aliases:
                    func_name = func_name.replace(root_name, self.aliases[root_name], 1)
                
                lower_name = func_name.lower()
                algo_family = None
                if re.search(r'\brsa\b', lower_name):
                    algo_family = "RSA"
                elif re.search(r'\bec\b', lower_name) or "elliptic" in lower_name:
                    algo_family = "ECC"
                elif "x25519" in lower_name or "x448" in lower_name:
                    algo_family = "X25519/X448"
                elif "ecdh" in lower_name:
                    algo_family = "ECDH"
                elif "ecdsa" in lower_name:
                    algo_family = "ECDSA"
                
                if not algo_family:
                    parts = func_name.split('.')
                    if len(parts) > 1 and parts[0] in self.var_origins:
                        algo_family, _ = self.var_origins[parts[0]]
                
                if algo_family:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            self.var_origins[target.id] = (algo_family, func_name)
        self.generic_visit(node)

    def visit_Call(self, node):
        func_name = self._get_func_name(node.func)
        if not func_name:
            self.generic_visit(node)
            return

        parts = func_name.split('.')
        base_var = parts[0]
        algo_family = None
        
        if base_var in self.var_origins:
            algo_family, original_func = self.var_origins[base_var]
            func_name = f"{original_func}.{'.'.join(parts[1:])}"

        root_name = func_name.split('.')[0]
        if root_name in self.aliases:
            func_name = func_name.replace(root_name, self.aliases[root_name], 1)

        lower_name = func_name.lower()
        
        # Check for ECDH/ECDSA in arguments (e.g., key.exchange(ec.ECDH()))
        is_ecdh_call = False
        is_ecdsa_call = False
        for arg in node.args:
            if isinstance(arg, ast.Call):
                arg_name = self._get_func_name(arg.func)
                if arg_name:
                    if "ecdh" in arg_name.lower():
                        is_ecdh_call = True
                    if "ecdsa" in arg_name.lower():
                        is_ecdsa_call = True

        # RSA / ECC Detection
        if re.search(r'\brsa\b', lower_name) or (algo_family == "RSA"):
            if "sign" in lower_name or "verify" in lower_name:
                self._add_finding(node, "RSA", "Digital Signature", "Replace with ML-DSA-65")
            elif "encrypt" in lower_name or "decrypt" in lower_name:
                self._add_finding(node, "RSA", "Encryption", "Replace with ML-KEM + AES-GCM")
            elif "generate" in lower_name:
                self._add_finding(node, "RSA", "AMBIGUOUS_USAGE", "Manual Review: Key generation detected.")

        elif re.search(r'\bec\b', lower_name) or (algo_family == "ECC"):
            if "sign" in lower_name or "verify" in lower_name or is_ecdsa_call:
                self._add_finding(node, "ECDSA", "Digital Signature", "Replace with ML-DSA-65")
            elif "exchange" in lower_name or "derive" in lower_name or is_ecdh_call:
                self._add_finding(node, "ECDH", "Key Exchange", "Replace with X25519MLKEM768 (Hybrid)")
            elif "generate" in lower_name:
                self._add_finding(node, "ECC", "AMBIGUOUS_USAGE", "Manual Review: Key generation detected.")

        # Modern Key Exchange Detection
        elif "x25519" in lower_name or "x448" in lower_name or (algo_family == "X25519/X448"):
            self._add_finding(node, "X25519/X448", "Key Exchange", "Replace with X25519MLKEM768 (Hybrid)")

        elif "ecdh" in lower_name or (algo_family == "ECDH"):
            self._add_finding(node, "ECDH", "Key Exchange", "Replace with X25519MLKEM768 (Hybrid)")

        elif "ecdsa" in lower_name or (algo_family == "ECDSA"):
            self._add_finding(node, "ECDSA", "Digital Signature", "Replace with ML-DSA-65")

        # SHA-1 Detection
        elif "sha1" in lower_name or "sha-1" in lower_name:
            self._add_finding(node, "SHA-1", "Hashing", "Replace with SHA-256 or Argon2id (if passwords)")

        self.generic_visit(node)

    def _get_func_name(self, node):
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            base = self._get_func_name(node.value)
            if base:
                return f"{base}.{node.attr}"
            return node.attr
        return None

    def _add_finding(self, node, algo, usage_type, recommendation):
        for f in self.findings:
            if f['line'] == node.lineno and f['algorithm'] == algo and f['usage_type'] == usage_type:
                return
        self.findings.append({
            "file": self.current_file,
            "line": node.lineno,
            "algorithm": algo,
            "usage_type": usage_type,
            "recommendation": recommendation
        })