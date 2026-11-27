#!/usr/bin/env python3
import argparse, json, socket, subprocess, requests

SEC_HEADERS = ["Strict-Transport-Security", "Content-Security-Policy",
               "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]
WORDLIST = "/usr/share/dirb/wordlists/common.txt"

def check_headers(url):
    r = requests.get(url, timeout=10)
    return {h: ("present" if h in r.headers else "MISSING") for h in SEC_HEADERS}

def scan_ports(host):
    out = subprocess.run(["nmap", "-sV", "-T4", host],
                         capture_output=True, text=True)
    return out.stdout

def brute_dirs(url):
    out = subprocess.run(["gobuster", "dir", "-u", url, "-w", WORDLIST, "-q"],
                         capture_output=True, text=True)
    return out.stdout

def find_subdomains(domain):
    found = []
    try:
        wildcard_ip = socket.gethostbyname(f"x9q7z3k1-nonexistent.{domain}")
    except socket.gaierror:
        wildcard_ip = None
    for w in open(WORDLIST):
        sub = f"{w.strip()}.{domain}"
        try:
            ip = socket.gethostbyname(sub)
        except socket.gaierror:
            continue
        if ip != wildcard_ip:
            found.append({"subdomain": sub, "ip": ip})
    return found

def main():
    p = argparse.ArgumentParser(description="Recon & Web Vuln Assessment Tool")
    p.add_argument("-d", "--domain", required=True, help="e.g. scanme.nmap.org")
    p.add_argument("--subs", action="store_true")
    p.add_argument("--ports", action="store_true")
    p.add_argument("--dirs", action="store_true")
    p.add_argument("--headers", action="store_true")
    p.add_argument("--all", action="store_true")
    a = p.parse_args()

    url = f"http://{a.domain}"
    report = {"target": a.domain}
    if a.all or a.headers: report["headers"] = check_headers(url)
    if a.all or a.ports:   report["ports"] = scan_ports(a.domain)
    if a.all or a.dirs:    report["dirs"] = brute_dirs(url)
    if a.all or a.subs:    report["subdomains"] = find_subdomains(a.domain)

    with open("report.json", "w") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
  
