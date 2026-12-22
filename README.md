Network Security Assessment Scanner

 1. Project overview
This project is a lightweight Python tool for basic TCP port assessment on a computer or network that the operator owns or has explicit permission to test. It attempts TCP connections to selected ports, records which ports accept connections, labels common services, and exports results as JSON.

Purpose: demonstrate foundational cybersecurity, networking, Python programming, and security documentation skills.

 2. Problem statement
Unnecessary exposed network services can increase an organization's attack surface.
A basic port assessment helps an administrator identify services that may need review.
An open port is not automatically a vulnerability; it is a finding that requires context and verification.

 4. Objectives
- Understand TCP ports and client-server connections.
- Check a selected set of TCP ports.
- Identify ports that accept connections.
- Save assessment results in a structured JSON file.
- Recommend defensive actions based on verified findings.
- 
 4. Tools and technologies
- Python 3
- Python standard library: socket, argparse, ipaddress, json
- Command line / terminal
- Git and GitHub (for version control and publishing)
No third-party Python packages are required.

 5. How it works
1. The operator supplies a target and a list/range of TCP ports.
2. The program resolves the target and, by default, blocks public IP addresses.
3. It attempts a TCP connection to each selected port with a timeout.
   
 6. Understanding results
- open: a TCP connection was accepted. Identify whether the service is required and securely configured.
- closed: the target responded but did not accept the connection on that port.
- filtered_or_timeout: no conclusive response arrived before the timeout. A firewall or network condition may be responsible.
- error: the scanner encountered an operating-system or socket error.
An open port alone is not proof of a security vulnerability.

 7. Learning outcomes
By completing and reviewing this project, I practiced:
- TCP/IP concepts and port numbers.
- The role of client-server connections.
- Python socket programming and timeout handling.
- Input validation and safe defaults.
- JSON report generation.
- Interpreting scan results without treating every open port as a vulnerability.
- Responsible and authorized security testing.
   
5. A successful connection is reported as open; an unsuccessful connection is reported as closed, filtered_or_timeout, or error.
6. Results are displayed and exported to JSON.
This is a basic TCP connect check. It does not identify software versions, prove vulnerabilities, exploit systems, or scan UDP ports.
