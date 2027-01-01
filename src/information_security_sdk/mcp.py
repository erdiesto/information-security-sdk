"""Small read-only MCP stdio server for local security assessment."""

import json
import os
import sys
from pathlib import Path

from .agents import assess
from .analysis import index_documents, retrieve, scan
from .protection import protect_me

TOOLS = [
    {"name": "protect_me", "description": "Read-only security assessment for an authorized workspace, using its approved security-policy.json.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "knowledge": {"type": "string"}}, "required": ["path"], "additionalProperties": False}},
    {"name": "security_scan", "description": "Read-only static scan of an authorized workspace directory.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"], "additionalProperties": False}},
    {"name": "security_assess", "description": "Evaluate static findings against the workspace security-policy.json.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "knowledge": {"type": "string"}}, "required": ["path"], "additionalProperties": False}},
    {"name": "security_knowledge", "description": "Retrieve relevant text from an authorized knowledge directory.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "query": {"type": "string"}}, "required": ["path", "query"], "additionalProperties": False}},
]


def scoped(root, value):
    if not isinstance(value, str) or len(value) > 1024:
        raise ValueError("Invalid workspace path")
    path = (root / value).resolve()
    if not path.is_relative_to(root):
        raise ValueError("Path must stay within the authorized workspace")
    return path


def call(root, name, args):
    allowed = {"protect_me": {"path", "knowledge"}, "security_scan": {"path"}, "security_assess": {"path", "knowledge"},
               "security_knowledge": {"path", "query"}}
    if name not in allowed or not isinstance(args, dict) or set(args) - allowed[name]:
        raise ValueError("Unknown tool or invalid arguments")
    path = scoped(root, args["path"])
    if name == "protect_me":
        policy = scoped(root, "security-policy.json")
        knowledge = scoped(root, args["knowledge"]) if "knowledge" in args else None
        return protect_me(path, policy, knowledge)
    if name == "security_scan":
        findings, warnings = scan(path)
        return {"findings": findings, "warnings": warnings}
    if name == "security_assess":
        policy = json.loads(scoped(root, "security-policy.json").read_text(encoding="utf-8"))
        knowledge = scoped(root, args["knowledge"]) if "knowledge" in args else None
        return assess(path, knowledge, policy)
    query = args["query"]
    if not isinstance(query, str) or len(query) > 500:
        raise ValueError("Invalid query")
    chunks, warnings = index_documents(path)
    return {"matches": retrieve(chunks, query), "warnings": warnings}


def handle(root, message):
    method = message.get("method")
    if "id" not in message:
        return None
    ident = message["id"]
    if method == "initialize":
        requested = message.get("params", {}).get("protocolVersion")
        versions = {"2024-11-05", "2025-03-26", "2025-06-18"}
        result = {"protocolVersion": requested if requested in versions else "2025-06-18",
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "infosec-sdk", "version": "0.1.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        try:
            params = message.get("params", {})
            value = call(root, params.get("name"), params.get("arguments", {}))
            result = {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}]}
        except (OSError, ValueError, KeyError, TypeError) as error:
            result = {"isError": True, "content": [{"type": "text", "text": str(error)}]}
    else:
        return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "Method not found"}}
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def main():
    workspace = os.environ.get("INFOSEC_SDK_WORKSPACE")
    if not workspace or not Path(workspace).is_dir():
        print("Set INFOSEC_SDK_WORKSPACE to an authorized directory", file=sys.stderr)
        raise SystemExit(3)
    root = Path(workspace).resolve()
    for line in sys.stdin:
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError("Invalid JSON-RPC message")
            response = handle(root, message)
        except (ValueError, TypeError, AttributeError):
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid message"}}
        if response is not None:
            print(json.dumps(response, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
