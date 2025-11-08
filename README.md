## Overview

"Payload" is a Python tool that demonstrates the critical danger of unencrypted (HTTP) web traffic. It uses `Scapy` to sniff packets on a network interface, filter for HTTP traffic, and parse the data (payload) to extract potential `username` and `password` submissions.

This tool is the "payoff" for **Task 6 (ARP Spoofer)**. When run simultaneously with an ARP spoofing attack, this script can capture credentials sent in plain text by a victim on the local network.

This script is built for educational purposes to tangibly demonstrate *why* HTTPS (SSL/TLS) is non-negotiable in modern web development.

## Core Features

-   **HTTP Filtering:** Uses `Scapy`'s `sniff` function to isolate traffic, specifically targeting HTTP requests (TCP Port 80).
-   **Payload Parsing:** Dives into the `Raw` layer of packets to find the data being sent.
-   **Keyword Detection:** Searches the raw data payload for common credential-related keywords (e.g., `username`, `password`, `pass`).
-   **Request Analysis:** Extracts the `Host` and `Path` from HTTP requests to show *which URL* the credentials were sent to.
-   **Integration-Ready:** Designed to run alongside `mitm_arp_spoofer.py` to analyze redirected traffic from a victim.

## How It Works

1.  **Sniffing:** The `scapy.sniff()` function is the core engine. It listens on a specified network interface (`iface`) and passes every packet it captures to a callback function (`prn=process_sniffed_packet`).
2.  **Filtering (Layer 7):** The `process_sniffed_packet` function checks if a packet contains an `http.HTTPRequest` layer.
3.  **Data Extraction (POST):** If the packet is an HTTP `POST` request (the method used to send forms), the script calls `get_login_info`.
4.  **Payload Analysis:** `get_login_info` accesses the `packet[scapy.Raw].load` field, which contains the raw bytes of the form data (e.g., `user=admin&pass=12345`).
5.  **Keyword Search:** It decodes this data and searches for a predefined list of keywords.
6.  **Alerting:** If a keyword is found, the script flags it as potential credentials and prints the full data payload and the URL it was sent to.

## Requirements

-   Python 3.x
-   `scapy` library (`pip install scapy`)
-   **Administrator (Windows) or root (Linux/macOS) privileges.**

## How to Use (In a MITM Attack)

**Warning: Only run this in a controlled lab environment on networks and devices you own.**

1.  **Terminal 1 (Attack):** Run the ARP Spoofer (Task 6) to redirect traffic.
    ```bash
    sudo python3 mitm_arp_spoofer.py
    ```
2.  **Terminal 2 (Sniff):** Run this script (Task 7) to analyze the redirected traffic. You must specify the interface you are sniffing on.
    ```bash
    # (Example interface name)
    sudo python3 http_credential_sniffer.py --interface en0
    ```
3.  **Victim Machine:** Browse to a *non-secure* `http://` website with a login form (e.g., `http://httpforever.com/` or `http://testphp.vulnweb.com/login.php`).
4.  **Observe:** When the victim enters credentials and hits "Login," Terminal 2 will light up with the captured data.

## DEFENSE / MITIGATION (The "Kazanma" Lesson)

This attack is **100% ineffective** against modern, secure websites. The mitigation is **HTTPS (HTTP Secure)**.

-   **SSL/TLS:** When a site uses HTTPS, the *entire* payload (including the HTTP request and the `Raw` data) is encrypted *before* it leaves the victim's browser.
-   **What We Would See:** If we ran this script against an HTTPS site, we would *not* see `http.HTTPRequest` or `Raw` data. We would only see encrypted "garbage" data (TLS/SSL packets) that we cannot read.
-   **HSTS (HTTP Strict Transport Security):** A modern security header that tells a browser: "NEVER contact me over HTTP. Only use HTTPS." This prevents users from accidentally visiting the non-secure version of a site.