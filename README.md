# Automated Recon & Web Security Assessment Tool

A command-line tool that automates the initial reconnaissance phase of ethical hacking and penetration testing.

## Features
- Security header analysis (HSTS, CSP, X-Frame-Options, etc.)
- Open port and service scanning (Nmap)
- Directory brute-forcing (Gobuster)
- Subdomain enumeration with wildcard DNS detection
- JSON report output

## Requirements
Kali Linux, Python 3, Nmap, Gobuster, dirb (wordlists), python3-requests

## Usage
    python3 recon.py -d scanme.nmap.org --headers --ports
    python3 recon.py -d scanme.nmap.org --all

## Disclaimer
For educational purposes and authorized testing only. Only scan systems you own or have written permission to test.
