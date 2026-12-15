# AI Wireshark Agent

An AI-powered network packet analysis tool that combines Python, TShark, and the OpenAI API to investigate packet captures and generate structured network investigation reports.

## Overview

The AI Wireshark Agent is a Python application designed to make network traffic analysis more accessible through natural-language interaction.

Users provide a packet capture file and describe what they want to investigate. The AI agent determines which analysis functions are relevant, executes the corresponding Python tools, interprets the returned results, and generates an organized investigation report.

The application uses **Wireshark's TShark command-line utility** to extract packet information and perform network traffic analysis. Python processes the extracted information, while the OpenAI API supports tool selection and report generation.

Reports are automatically generated in Markdown and PDF formats.

## Features

### Packet Capture Analysis
- Read `.pcap`, `.pcapng`, and `.cap` packet capture files.
- Extract structured packet information using TShark.
- Support IPv4 and IPv6 address fields in applicable analyses.

### DNS Analysis
- Count DNS queries and responses.
- Identify frequently queried domains.
- Examine DNS query and response record types.
- Analyze DNS response codes.
- Examine answer counts and response times when available.
- Correlate DNS queries and responses using transaction IDs, endpoints, ports, query names, and query types.

### TCP Analysis
- Identify TCP retransmissions using TShark's analysis indicators.
- Examine TCP SYN requests and SYN-ACK responses.
- Verify TCP three-way handshake completion using sequence and acknowledgment numbers.
- Classify observed handshake attempts as complete, incomplete, or unanswered.

### Network Traffic Analysis
- Analyze protocol distribution and packet percentages.
- Identify unique IP addresses.
- Count packets sent and received by each IP address.
- Summarize TCP and UDP conversations.
- Report conversation endpoints, packet counts, and transferred bytes.

### AI-Powered Investigation
- Accept investigation requests in natural language.
- Select relevant Python analysis functions.
- Combine results from multiple analysis tools.
- Generate organized investigation narratives.
- Distinguish observed findings from interpretations and limitations.

### Automated Reporting
- Generate Markdown investigation reports.
- Generate PDF investigation reports.
- Include structured tables containing analysis results.
- Save reports automatically in the project's `reports/` directory.

## Architecture

The application uses three main Python modules.

| File | Responsibility |
|---|---|
| `main.py` | Packet extraction and network analysis functions |
| `agent.py` | AI agent, tool definitions, tool execution, and result validation |
| `report_generator.py` | Markdown and PDF report generation |

### Investigation Workflow

1. The user selects a packet capture.
2. The user submits a natural-language investigation request.
3. The AI agent determines which analysis tools are relevant.
4. Python executes the selected analysis functions.
5. TShark extracts and analyzes packet information.
6. The agent receives the results and generates an investigation narrative.
7. The report generator produces Markdown and PDF reports.

## Technologies Used

- **Python 3.11.9** – Application development and data processing.
- **Wireshark / TShark 4.6.10** – Packet capture extraction and protocol analysis.
- **OpenAI API** – Natural-language tool selection and investigation reporting.
- **OpenAI Python SDK** – API integration.
- **ReportLab** – PDF report generation.
- **CSV and Python standard library** – Structured output processing and data handling.

## Project Structure

```text
ai-wireshark-agent/
│
├── main.py
├── agent.py
├── report_generator.py
│
├── data/
│   └── captures/
│       ├── dns.cap
│       ├── tcp-ecn-sample.pcap
│       └── mixed-protocols.pcap
│
├── reports/
│   ├── investigation_*.md
│   └── investigation_*.pdf
│
└── README.md
```

The capture files listed above are examples used during development and testing. Additional compatible captures can be placed in `data/captures/`.

## Installation and Configuration

### 1. Prerequisites

Before running the application, install:

- Python 3.11 or a compatible Python version.
- Wireshark, including TShark.
- An OpenAI API key.

The current application configuration uses the following TShark path:

```python
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"
```

If TShark is installed elsewhere, update this path in `main.py`.

### 2. Clone the Repository

```bash
git clone https://github.com/ifelwindapo/ai-wireshark-agent.git
```

Navigate into the project directory:

```bash
cd ai-wireshark-agent
```

### 3. Install Python Dependencies

```bash
pip install openai reportlab
```

The remaining imported modules are included in Python's standard library.

### 4. Configure the OpenAI API Key

The application uses the OpenAI API through the Python SDK.

In PowerShell, configure your API key for the current terminal session:

```powershell
$env:OPENAI_API_KEY = "your-api-key"
```

Do not hardcode your API key in the source code or commit it to GitHub.

## Running the Application

Start the agent from the project directory:

```powershell
python agent.py
```

The application will prompt you for a packet capture path:

```text
Enter the path to your packet capture (.pcap, .pcapng, or .cap):
>
```

For example:

```text
data/captures/dns.cap
```

Next, describe the investigation:

```text
What would you like me to investigate?
>
```

The agent will execute the relevant analysis tools and generate the investigation reports.

Generated files are saved in:

```text
reports/
```

## Example Investigation Requests

### Comprehensive Network Analysis

```text
Perform a comprehensive analysis of this packet capture.

Identify the protocols present, IP address activity,
network conversations, TCP handshake activity,
and retransmissions where applicable.

Explain the observed traffic and distinguish
direct evidence from interpretations.
```

### DNS Investigation

```text
Perform a detailed DNS investigation.

Analyze DNS queries, responses, frequently queried
domains, response codes, record types, answer counts,
and query-response correlations.

Explain the findings and identify limitations.
```

### TCP Investigation

```text
Analyze TCP handshake activity and retransmissions.

Identify completed and incomplete handshakes,
relevant endpoints, and retransmission events.

Explain what the evidence supports without
assuming that retransmissions prove packet loss.
```

## Testing and Evaluation

The application was tested using three packet captures representing different network traffic scenarios.

| Test Capture | Primary Focus | Observed Results |
|---|---|---|
| `dns.cap` | DNS traffic | Query-response correlation, response codes, record types, and response times |
| `tcp-ecn-sample.pcap` | TCP traffic | TCP conversations, handshake verification, and retransmission analysis |
| `mixed-protocols.pcap` | Mixed traffic | Protocol distribution, IP activity, multiple conversations, two completed handshakes, and one retransmission |

### Mixed-Protocol Test Results

The mixed-protocol test capture contained 22 packets.

The analysis identified:

- 6 unique IP addresses.
- 3 network conversations.
- 2 completed TCP three-way handshakes.
- 1 TCP retransmission.
- Multiple protocol classifications, including TCP, ARP, DNS, TLS, HTTP, and data-related classifications.

The application successfully generated both Markdown and PDF investigation reports.

## Limitations

The application is an analytical assistant, not a complete network intrusion detection or incident response system.

Current limitations include:

- Findings depend on the contents and completeness of the supplied packet capture.
- TShark's protocol dissectors and analysis indicators influence the extracted results.
- A detected TCP retransmission does not independently establish packet loss or its cause.
- DNS query-response correlation depends on the identifying fields available in the capture.
- IP activity counts packet appearances at source and destination addresses; these are not unique packet counts per host.
- Conversation summaries group traffic by protocol and endpoint pairs, which may combine distinct sessions that reuse the same endpoints.
- The current handshake analyzer focuses on the initial handshake identified for each TCP stream and does not fully classify repeated connection attempts within a stream.
- The AI-generated narrative may require human review to ensure interpretations remain consistent with the structured evidence.
- The application does not independently determine whether an IP address or domain is malicious.

Results should be interpreted in the context of the capture and should not be treated as definitive security conclusions.

## Future Improvements

Potential future development includes:

- More advanced TCP stream and connection-attempt analysis.
- Expanded DNS analysis and correlation.
- Additional protocol-specific analysis functions.
- Improved validation of AI-generated investigation narratives.
- More detailed reporting and visualizations.
- Configurable TShark installation paths.
- Automated testing with a broader range of packet captures.

---

*This project was developed as an exploration of Python-based network analysis, AI tool integration, and automated investigation reporting.*