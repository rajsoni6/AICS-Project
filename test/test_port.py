from phase1_recon.port_scanner import PortScanner
import time

start = time.time()
p = PortScanner("dimplexa.com")
r = p.scan()
elapsed = round(time.time() - start, 1)

print(f"Scan done in {elapsed}s")
print(f"Open ports: {len(r['open_ports'])}")
for port in r['open_ports']:
    print(f"  {port['port']}/tcp -> {port['service']}")
