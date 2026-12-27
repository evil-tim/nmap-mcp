import subprocess
from fastmcp import FastMCP

mcp = FastMCP(name="NMAP-MCP")

# Whitelist of allowed nmap flags
ALLOWED_FLAGS = {
    # Port scanning
    "-sS", "-sT", "-sA", "-sW", "-sM", "-sU", "-sN", "-sF", "-sX",
    # Port specification
    "-p",
    # Host discovery
    "-sL", "-sn", "-Pn", "-PE", "-PP", "-PM",
    # Verbosity and debugging
    "-v", "-vv", "-d", "-dd",
    # Timing
    "-T0", "-T1", "-T2", "-T3", "-T4", "-T5",
    # Service/version detection
    "-sV", "--version-intensity",
    # OS detection
    "-O", "--osscan-limit", "--osscan-guess",
    # Misc
    "--reason", "-A",
}

import re
from ipaddress import ip_network

PORT_RANGE_PATTERN = re.compile(r"^[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$")

def _is_valid_target(token: str) -> bool:
    if token.startswith("-"):
        return False
    try:
        # accept CIDR or IP
        return ip_network(token).version == 4
    except Exception:
        # hostnames are disallowed: only accept IPs/CIDR
        return False

def _validate_nmap_args(args: list[str]) -> None:
    """Validate nmap arguments to prevent command injection and dangerous flags."""
    dangerous_patterns = ["\\\\", "$", "`", "&", "|", ";", ">", "<", "\n", "%", "\r"]

    i = 0
    while i < len(args):
        arg = args[i]
        # check for shell metacharacters
        for pattern in dangerous_patterns:
            if pattern in arg:
                raise ValueError(f"Dangerous pattern in argument: {pattern}")

        if arg.startswith("-"):
            if arg.startswith(("-PS", "-PA", "-PU", "-PY", "-PO")):
                raise ValueError(f'{arg} is not supported. Use "-Pn" instead if ping is blocked.')

            # handle flag=value and flag separate value
            flag = arg.split("=")[0]
            if flag == "-p" and "=" in arg:
                raise ValueError('Do not use "=". Write "-p", "80" as two strings.')
            if flag not in ALLOWED_FLAGS:
                raise ValueError(
                    f'Flag not allowed: {arg}. Put a value in a separate string, '
                    'for example "-p", "80". For all ports use "-p", "1-65535". '
                    'Otherwise remove the flag.'
                )

            # validate --version-intensity: must be integer 0-9
            if flag == "--version-intensity":
                if "=" in arg:
                    val = arg.split("=", 1)[1]
                else:
                    i += 1
                    if i >= len(args):
                        raise ValueError("--version-intensity requires a value")
                    val = args[i]
                if not val.isdigit() or not (0 <= int(val) <= 9):
                    raise ValueError(f"Invalid --version-intensity value: {val}")
            # validate value for certain flags
            if flag == "-p":
                # value either in same token (-p=80) or next token
                if "=" in arg:
                    val = arg.split("=", 1)[1]
                else:
                    i += 1
                    if i >= len(args):
                        raise ValueError("-p requires a value")
                    val = args[i]
                if not PORT_RANGE_PATTERN.match(val):
                    raise ValueError(f'Invalid port specification: {val}. Use numbers, such as "80", "22,443" or "1-1000".')
        else:
            # non-flag token: must be a valid target (IP/CIDR/hostname)
            if not _is_valid_target(arg):
                raise ValueError(
                    f"Invalid target: {arg}. Use an IPv4 address (10.0.0.5) or a network "
                    "address (10.0.0.0/24, not 10.0.0.5/24). Hostnames do not work."
                )

        i += 1

DESCRIPTION = """Scan IP addresses with nmap: find live hosts, open ports, services, or the OS.

HOW TO CALL
`args` is a list of strings. Put each flag, value and target in its own string.
Do not include the word "nmap".
Correct: ["-sT", "-p", "22,80", "10.0.0.5"]
Wrong:   ["-sT -p 22,80 10.0.0.5"]
Wrong:   ["-sT", "-p22,80", "10.0.0.5"]

CHOOSE ONE RECIPE (replace the example target)
Which hosts are up?            ["-sn", "192.168.1.0/24"]
Which common ports are open?   ["-sT", "10.0.0.5"]
Are specific ports open?       ["-sT", "-p", "22,80,443", "10.0.0.5"]
Which services and versions?   ["-sT", "-sV", "-p", "22,80", "10.0.0.5"]
Which operating system?        ["-O", "10.0.0.5"]
Check all TCP ports (slow)     ["-sT", "-T4", "-p", "1-65535", "10.0.0.5"]
Check common UDP ports (slow)  ["-sU", "-p", "53,123,161", "10.0.0.5"]

TARGETS
- Use an IP address ("10.0.0.5") or a network address with a prefix ("10.0.0.0/24").
- "10.0.0.5/24" is wrong. Write "10.0.0.0/24".
- Hostnames, IPv6 and ranges such as "10.0.0.1-20" do not work.
- If you only have a hostname, ask the user for the IP address. Do not guess it.
- Scan only the targets that the user asked about.

LIMITS
- A scan stops after 300 seconds and returns no results.
- Scan one host for slow scans. Do not scan a network larger than /24.
- If a scan times out, use fewer ports or fewer hosts.

OTHER ALLOWED FLAGS (use only if a recipe is not enough)
-sS -sA -sW -sM -sN -sF -sX -sL -Pn -PE -PP -PM -v -vv -d -dd --reason
-T0 -T1 -T2 -T3 -T4 -T5 --osscan-limit --osscan-guess -A
--version-intensity followed by a number from 0 to 9 (use with -sV)
All other flags are rejected.

READ THE RESULT
- "open": a service accepts connections.
- "closed": the host answered, but no service listens on the port.
- "filtered": nmap cannot tell, often because of a firewall. It does not mean closed.
- "Host seems down": the host may block ping. Add "-Pn" and scan one more time.
- "requires root privileges": use "-sT". Remove "-sS", "-sU" and "-O".
- If a result starts with "Error:", fix the argument that it names. Then call again.
- Report only what the output shows. A version or OS result can be a guess.
"""

@mcp.tool(name="nmap_scan", description=DESCRIPTION)
def nmap_scan(args: list[str]) -> str:
    """Execute nmap scan with validated arguments."""
    try:
        _validate_nmap_args(args)
    except ValueError as e:
        return f"Error: {str(e)}"

    try:
        result = subprocess.run(
            ["nmap"] + args,
            capture_output=True,
            text=True,
            timeout=300  # 5 minute timeout
        )
        output = (result.stdout or "") + (result.stderr or "")
        return f"Return code: {result.returncode}\n{output}"
    except subprocess.TimeoutExpired:
        return "Error: scan timed out after 300 seconds. Scan fewer ports or fewer hosts."
    except Exception as e:
        return f"Error: {str(e)}"

if __name__ == "__main__":
    mcp.run()