import ast

class CryptoVisitor(ast.NodeVisitor):
    def __init__(self):
        self.findings = []
        self.current_file = ""
        self.aliases = {}
        # Track variable origins: var_name -> original_function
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
        # Track what function created this variable
        if isinstance(node.value, ast.Call):
            func_name = self._get_func_name(node.value.func)
            if func_name:
                # Resolve alias for the function
                root_name = func_name.split('.')[0]
                if root_name in self.aliases:
                    func_name = func_name.replace(root_name, self.aliases[root_name], 1)
                
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.var_origins[target.id] = func_name
        self.generic_visit(node)

    def visit_Call(self, node):
        func_name = self._get_func_name(node.func)
        if not func_name:
            self.generic_visit(node)
            return

        # Resolve variable origins: if calling key.sign(), check what key is
        parts = func_name.split('.')
        if parts[0] in self.var_origins:
            original_func = self.var_origins[parts[0]]
            func_name = f"{original_func}.{'.'.join(parts[1:])}"

        # Resolve alias
        root_name = func_name.split('.')[0]
        if root_name in self.aliases:
            func_name = func_name.replace(root_name, self.aliases[root_name], 1)

        lower_name = func_name.lower()
        
        # Context-Aware Detection
        if "rsa" in lower_name:
            if "sign" in lower_name or "verify" in lower_name:
                self._add_finding(node, "RSA", "Digital Signature", "Replace with ML-DSA-65")
            elif "encrypt" in lower_name or "decrypt" in lower_name or "generate" in lower_name:
                self._add_finding(node, "RSA", "Encryption/KeyGen", "Replace with ML-KEM-768")
            else:
                self._add_finding(node, "RSA", "Unknown Context", "Review manually.")

        elif "ec" in lower_name or "elliptic" in lower_name:
            if "sign" in lower_name or "verify" in lower_name:
                self._add_finding(node, "ECC", "Digital Signature", "Replace with ML-DSA-65")
            elif "exchange" in lower_name or "generate" in lower_name:
                self._add_finding(node, "ECC", "Key Exchange/Encryption", "Replace with ML-KEM-768")
            else:
                self._add_finding(node, "ECC", "Unknown Context", "Review manually.")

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
        # Avoid duplicate findings on the same line for the same algorithm
        for f in self.findings:
            if f['line'] == node.lineno and f['algorithm'] == algo:
                return
                
        self.findings.append({
            "file": self.current_file,
            "line": node.lineno,
            "algorithm": algo,
            "usage_type": usage_type,
            "recommendation": recommendation
        })