import ipaddress
import subprocess


def ping(host):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:  # not an IP address: nothing is run
        return False
    result = subprocess.run(["ping", "-c", "1", str(address)], capture_output=True)
    return result.returncode == 0
