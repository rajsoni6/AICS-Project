import sys
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

from phase1_recon.recon_manager import ReconManager

if __name__ == "__main__":
    domain = input("Enter target domain (e.g. google.com): ").strip()

    recon  = ReconManager(domain)
    result = recon.run()

    print("\n" + "="*60)
    print(f"  AIRECON - Phase 1 Results: {domain}")
    print("="*60)

    print(f"\n[IP Address]  {result['dns'].get('IP', 'N/A')}")

    print(f"\n[A Records]")
    for r in result['dns'].get('A', []):
        print(f"  -> {r}")

    print(f"\n[NS Records]")
    for r in result['dns'].get('NS', []):
        print(f"  -> {r}")

    print(f"\n[MX Records]")
    for r in result['dns'].get('MX', []):
        print(f"  -> {r}")

    print(f"\n[Subdomains Found]")
    subs = result['dns'].get('subdomains', [])
    if subs:
        for s in subs:
            print(f"  -> {s['subdomain']} ({s['ip']})")
    else:
        print("  -> None found")

    print(f"\n[WHOIS]")
    w = result['whois']
    print(f"  Registrar   : {w.get('registrar', 'N/A')}")
    print(f"  Created     : {w.get('creation_date', 'N/A')}")
    print(f"  Expires     : {w.get('expiration_date', 'N/A')}")
    print(f"  Org         : {w.get('org', 'N/A')}")
    print(f"  Country     : {w.get('country', 'N/A')}")

    print(f"\n[SSL Certificate]")
    s = result['ssl']
    print(f"  Has SSL     : {s.get('has_ssl', False)}")
    print(f"  Issuer      : {s.get('issuer', 'N/A')}")
    print(f"  Expires     : {s.get('expires_on', 'N/A')}")
    print(f"  Days Left   : {s.get('days_remaining', 'N/A')}")
    print(f"  Cipher      : {s.get('cipher_suite', 'N/A')}")

    print("\n" + "="*60)
    print(f"  JSON saved in /reports/ folder")
    print("="*60 + "\n")
