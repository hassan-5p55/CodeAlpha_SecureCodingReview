"""
secure_code_analyzer.py
Heuristic static analyzer for Python source files.
CodeAlpha Cybersecurity Internship - Task 3
"""

import ast
import sys

RISKY_CALLS = {
    "eval": "Arbitrary code execution risk (CWE-95).",
    "exec": "Arbitrary code execution risk (CWE-95).",
    "os.system": "Possible OS command injection (CWE-78).",
    "os.popen": "Possible OS command injection (CWE-78).",
    "subprocess.call": "Check for shell=True - command injection risk (CWE-78).",
    "pickle.loads": "Insecure deserialization can lead to RCE (CWE-502).",
    "hashlib.md5": "MD5 is broken - don't use for passwords (CWE-327).",
    "hashlib.sha1": "SHA1 is weak for security-sensitive hashing (CWE-327).",
}

class SecurityVisitor(ast.NodeVisitor):
    def __init__(self):
        self.findings = []

    def _call_name(self, node):
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            parts, cur = [], node.func
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            return ".".join(reversed(parts))
        return None

    def visit_Call(self, node):
        name = self._call_name(node)
        if name in RISKY_CALLS:
            self.findings.append((node.lineno, name, RISKY_CALLS[name]))
        self.generic_visit(node)

    def visit_BinOp(self, node):
        if isinstance(node.op, ast.Add) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            if any(k in node.left.value.upper() for k in ["SELECT ", "INSERT ", "UPDATE ", "DELETE "]):
                self.findings.append((node.lineno, "SQL string concat", "Possible SQL Injection (CWE-89)."))
        self.generic_visit(node)

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name) and "secret" in target.id.lower():
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    self.findings.append((node.lineno, target.id, "Hardcoded secret/key (CWE-798)."))
        self.generic_visit(node)

def analyze(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=filepath)
    visitor = SecurityVisitor()
    visitor.visit(tree)
    return visitor.findings

def main():
    if len(sys.argv) < 2:
        print("Usage: python secure_code_analyzer.py <file.py>")
        sys.exit(1)
    filepath = sys.argv[1]
    findings = analyze(filepath)
    print(f"\nSecurity Scan Report: {filepath}")
    print("="*60)
    if not findings:
        print("No obvious issues found by this heuristic scanner.")
    else:
        for lineno, name, msg in findings:
            print(f"[Line {lineno}] {name}\n   -> {msg}\n")
    print(f"Total findings: {len(findings)}")
    print("\nNote: pair with 'bandit' for production-grade scanning: pip install bandit; bandit -r yourfile.py")

if __name__ == "__main__":
    main()