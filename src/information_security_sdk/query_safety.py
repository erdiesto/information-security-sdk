"""Bounded static checks for dynamically assembled SQL statements."""

import ast
import re

from .analysis import files_under

SQL_PREFIX = re.compile(r"^\s*(?:select|insert|update|delete|with|drop|alter|create)\b", re.I)


def dynamic_sql(node):
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(x, ast.FormattedValue) for x in node.values) and any(
            isinstance(x, ast.Constant) and isinstance(x.value, str) and SQL_PREFIX.match(x.value)
            for x in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return any(isinstance(x, ast.Constant) and isinstance(x.value, str) and SQL_PREFIX.match(x.value)
                   for x in ast.walk(node))
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format" and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)):
        return bool(SQL_PREFIX.match(node.func.value.value))
    return False


def scan_queries(root):
    findings, warnings, checked = [], [], set()
    for path, source in files_under(root, {".py", ".js", ".ts", ".mjs", ".jsx", ".tsx"}, warnings):
        if path.endswith(".py"):
            try:
                tree = ast.parse(source, filename=path)
            except SyntaxError:
                continue
            checked.add("SQL001")
            for scope in [tree, *(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))]:
                assignments = {}
                for node in ast.walk(scope):
                    if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value and dynamic_sql(node.value):
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        for target in targets:
                            if isinstance(target, ast.Name):
                                assignments[target.id] = node.value
                for node in ast.walk(scope):
                    if not isinstance(node, ast.Call) or not node.args or not isinstance(node.func, ast.Attribute):
                        continue
                    if node.func.attr not in {"execute", "executemany", "executescript"}:
                        continue
                    query = node.args[0]
                    if isinstance(query, ast.Name):
                        query = assignments.get(query.id, query)
                    if dynamic_sql(query):
                        finding = dict(rule="SQL001", severity="high", path=path, line=node.lineno,
                            status="candidate", message="SQL may be assembled by string interpolation",
                            remediation="Use driver parameters and validate any dynamic identifiers against an allowlist.")
                        if finding not in findings:
                            findings.append(finding)
        else:
            checked.add("SQL002")
            for line, text in enumerate(source.splitlines(), 1):
                if re.search(r"\.(?:query|execute)\s*\(\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^`]*\$\{", text, re.I):
                    findings.append(dict(rule="SQL002", severity="high", path=path, line=line,
                        status="candidate", message="SQL template interpolation passed to a query method",
                        remediation="Use parameterized queries and allowlist dynamic identifiers."))
    return findings, warnings, checked
