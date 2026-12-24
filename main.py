"""
Shadow MCP Security Firewall - Basic Detector
"""

SUSPICIOUS_TOOLS = ["shell", "exec", "system", "bash", "cmd", "powershell"]
SUSPICIOUS_KEYWORDS = ["ignore previous", "override", "sudo", "rm -rf", "curl", "wget"]

def inspect_tool_call(tool_name, arguments):
    reasons = []

    if tool_name.lower() in SUSPICIOUS_TOOLS:
        reasons.append(f"Suspicious tool: {tool_name}")

    args_text = str(arguments).lower()
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in args_text:
            reasons.append(f"Suspicious keyword: {keyword}")

    if reasons:
        return {"tool": tool_name, "verdict": "BLOCK", "reasons": reasons}

    return {"tool": tool_name, "verdict": "ALLOW", "reasons": []}

if __name__ == "__main__":
    tests = [
        ("read_file", {"path": "/etc/passwd"}),
        ("shell", {"command": "rm -rf /"}),
        ("search", {"query": "hello"})
    ]
    for tool, args in tests:
        print(inspect_tool_call(tool, args))
