import ipaddress
import subprocess


def ping(host):
    address = ipaddress.ip_address(host)  # raises ValueError for anything else
    result = subprocess.run(["ping", "-c", "1", str(address)], capture_output=True)
    return result.returncode == 0
