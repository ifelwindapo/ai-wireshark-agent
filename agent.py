import json
from pathlib import Path

from openai import OpenAI, APIStatusError

from report_generator import generate_reports

from main import (
    read_packet_capture,
    summarize_dns_activity,
    analyze_tcp_retransmissions,
    analyze_tcp_handshakes,
    summarize_conversations,
    analyze_protocol_distribution,
    analyze_ip_addresses,
)


# ==========================================
# 1. OPENAI CONFIGURATION
# ==========================================

client = OpenAI()

MODEL = "gpt-4.1-mini"


# ==========================================
# 2. NETWORK ANALYSIS FUNCTIONS
# ==========================================

def build_available_functions(capture_path):

    def analyze_dns():
        packets = read_packet_capture(capture_path, limit=None)
        return summarize_dns_activity(packets)

    def analyze_retransmissions():
        return analyze_tcp_retransmissions(capture_path)

    def analyze_handshakes():
        return analyze_tcp_handshakes(capture_path)

    def analyze_protocols():
        return analyze_protocol_distribution(capture_path)

    def analyze_ip_activity():
        return analyze_ip_addresses(capture_path)

    def analyze_conversations():
        conversations = summarize_conversations(capture_path)
        return list(conversations.values())

    return {
        "analyze_dns": analyze_dns,
        "analyze_retransmissions": analyze_retransmissions,
        "analyze_handshakes": analyze_handshakes,
        "analyze_conversations": analyze_conversations,
        "analyze_protocols": analyze_protocols,
        "analyze_ip_activity": analyze_ip_activity,
    }


# ==========================================
# 3. AI TOOL DEFINITIONS
# ==========================================

tools = [
    {
        "type": "function",
        "name": "analyze_dns",
        "description": (
            "Analyze DNS queries, responses, and frequently "
            "queried domains in the selected packet capture."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "analyze_retransmissions",
        "description": (
            "Analyze the selected packet capture for TCP retransmissions."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "analyze_handshakes",
        "description": (
            "Analyze TCP three-way handshake activity in the selected "
            "capture. Identify SYN requests, matching SYN-ACK responses, "
            "and final ACK packets. Classify handshake attempts as "
            "completed, incomplete, or unanswered."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "analyze_conversations",
        "description": (
            "Summarize TCP and UDP network conversations, endpoints, "
            "packet counts, and bytes transferred."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "analyze_protocols",
        "description": (
            "Analyze the distribution of network protocols in the "
            "selected capture. Return packet counts and percentages."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "analyze_ip_activity",
        "description": (
            "Analyze IP address activity in the selected capture. "
            "Identify unique IP addresses, packets sent, packets "
            "received, and total packet appearances."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    }
]


# ==========================================
# 4. TOOL RESULT VALIDATION
# ==========================================

TOOL_REQUIRED_FIELDS = {
    "analyze_dns": [
        "dns_packets",
        "queries",
        "responses",
        "domains",
        "query_record_types",
        "response_record_types",
        "response_codes",
        "query_response_correlation",
        "matched_query_response_count",
        "unmatched_query_count",
        "unmatched_responses"
    ],
    "analyze_retransmissions": [
        "retransmission_count",
        "packets"
    ],
    "analyze_handshakes": [
        "syn_requests",
        "syn_ack_responses",
        "syn_packets",
        "completed_handshakes",
        "incomplete_handshakes",
        "unanswered_syn_requests",
        "handshake_attempts"
    ],
    "analyze_conversations": None,
    "analyze_protocols": [
        "total_packets",
        "protocol_counts",
        "protocol_percentages"
    ],
    "analyze_ip_activity": [
        "total_packets",
        "unique_ip_addresses",
        "ip_activity"
    ]
}


def validate_tool_result(tool_name, result):
    """Check whether an analysis tool returned its expected structure."""

    # Conversation analysis returns a list.
    if tool_name == "analyze_conversations":
        if isinstance(result, list):
            return True, "Valid conversation results."

        return False, "Expected a list of conversations."

    # Other analysis tools should return dictionaries.
    if not isinstance(result, dict):
        return False, "Expected a dictionary result."

    required_fields = TOOL_REQUIRED_FIELDS.get(tool_name)

    if required_fields is None:
        return False, "No validation structure is defined."

    missing_fields = [
        field for field in required_fields
        if field not in result
    ]

    if missing_fields:
        return False, (
            "Missing required fields: "
            + ", ".join(missing_fields)
        )

    # The handshake analyzer must return a list of attempts.
    if tool_name == "analyze_handshakes":
        if not isinstance(result["handshake_attempts"], list):
            return False, "Expected handshake_attempts to be a list."

    return True, "Result structure is valid."


# ==========================================
# 5. ERROR REPORTING
# ==========================================

def report_api_error(error):

    print("\nOpenAI API Error")
    print("----------------")

    print("Error type:", type(error).__name__)
    print("Message:", str(error))

    if isinstance(error, APIStatusError):
        print("HTTP status:", error.status_code)

        if error.response is not None:
            print("Response body:", error.response.text)


# ==========================================
# 6. AI AGENT
# ==========================================

def run_agent(user_request, capture_path):

    available_functions = build_available_functions(capture_path)

    analysis_results = {}

    instructions = """
    You are an AI network analysis assistant.

    Your task is to investigate the selected packet
    capture using the available Python analysis tools.

    INVESTIGATION PROCESS:

    1. Understand the user's investigation request.
    2. Determine which analysis tools are necessary.
    3. For questions involving multiple aspects of
       network activity, use multiple relevant tools.
    4. Execute the selected tools and collect their results.
    5. Compare and interpret the results together.
    6. Produce one organized investigation report.

    TOOL SELECTION:

    - Use analyze_dns for DNS activity.
    - Use analyze_retransmissions for TCP retransmissions.
    - Use analyze_handshakes for TCP three-way handshake activity.
    - Use analyze_conversations for TCP and UDP conversations.
    - Use analyze_protocols for protocol distribution.
    - Use analyze_ip_activity for IP address activity.

    For a broad network overview, use all relevant
    analysis tools rather than relying on just one.

    For a specific question, only use the tools
    necessary to answer it.

    REPORTING:

    Organize broad investigation reports into:

    1. Executive Summary
    2. Protocol Distribution
    3. IP Address Activity
    4. Network Conversations
    5. TCP Retransmissions
    6. TCP Handshake Activity (when relevant)
    7. DNS Activity (when relevant)
    8. Overall Observations and Limitations

    Do not include sections for analyses that were
    not performed.

    TOOL RESULT VALIDATION:

    Every tool result includes a status.

    - If status is "success", use the returned data.
    - If status is "error", do not treat the result as a
      successful analysis.
    - If a tool fails, clearly identify which analysis
      could not be completed.
    - Do not interpret missing results as zero activity.
    - Do not describe an investigation as comprehensive
      if one or more requested analyses failed.
    - Only include findings from successfully completed tools.

    ACCURACY AND INTERPRETATION:

    Never invent packet counts, IP addresses,
    domains, or network findings.

    Distinguish observations from conclusions.

    TCP HANDSHAKES:

    - Use the handshake analysis results to distinguish
      completed, incomplete, and unanswered attempts.
    - A completed handshake requires a matching SYN,
      SYN-ACK, and final ACK.
    - Only classify a handshake as complete when the
      analyzer confirms the expected sequence numbers.
    - Report the number of completed handshakes,
      incomplete handshakes, and unanswered SYN requests.
    - Include relevant client and server endpoints.
    - Include frame numbers when available.
    - Do not interpret an incomplete handshake as proof
      that a connection failed.
    - A missing packet may be caused by capture limitations,
      including a capture that started late or ended early.
    - Do not claim that a handshake completed if the
      analyzer could not confirm the final ACK.

    DNS:

    - Only describe DNS-specific findings if the
      DNS analysis tool was successfully executed.
    - If DNS analysis was not requested or performed,
      state that DNS-specific analysis was not performed.
    - Never imply that DNS activity was absent when
      the DNS analysis tool was not executed.
    - Do not confuse protocol distribution with a
      complete DNS investigation.
    - Report query and response counts separately.
    - Use the analyzer's correlation results; never infer
      matching from equal query and response totals.
    - DNS response code 0 means NOERROR. This does not
      by itself prove that the requested name has an answer.
    - DNS response code 3 means NXDOMAIN for that response.
    - Report answer counts when available. Do not claim
      successful name resolution solely from NOERROR.
    - Use returned record-type names and counts. If a type
      is numeric and not decoded, label it as numeric.
    - Do not identify a host's role or ownership solely
      from its IP address or port number.

    RETRANSMISSIONS:

    - A result of zero means no retransmissions were
      identified by the analysis.
    - Do not claim that packet loss was impossible.
    - Do not infer overall connection stability from
      the absence of detected retransmissions.
    - Do not state that packet loss was or was not detected
      unless a dedicated packet-loss analysis was performed.

    IP ACTIVITY:

    - Describe traffic as bidirectional when both
      sending and receiving activity is observed.
    - Do not automatically describe traffic as balanced
      when the packet counts differ.

    REPORT ORGANIZATION:

    - Use sequential section numbers.
    - Do not include sections for tools that were not run.
    - Clearly identify incomplete investigations.

    Only make claims supported by successful tool results.
    """

    print("\nAI Wireshark Agent is investigating...\n")

    # Initial request to the AI.
    try:
        response = client.responses.create(
            model=MODEL,
            instructions=instructions,
            input=user_request,
            tools=tools
        )

    except APIStatusError as error:
        report_api_error(error)
        return

    except Exception as error:
        report_api_error(error)
        return

    # ======================================
    # 7. TOOL-CALLING LOOP
    # ======================================

    executed_tools = set()
    cached_tool_results = {}
    max_rounds = 8

    def finish_report(final_response):
        report_text = final_response.output_text

        print("\nAgent Analysis:")
        print(report_text)

        try:
            report_files = generate_reports(
                report_text,
                capture_path,
                analysis_results
            )
            print("\nInvestigation reports generated successfully!")
            print("Markdown:", report_files["markdown"])
            print("PDF:", report_files["pdf"])
        except Exception as error:
            print("\nReport generation failed:", error)

    for iteration in range(max_rounds):

        function_calls = [
            item for item in response.output
            if item.type == "function_call"
        ]

        if not function_calls:
            finish_report(response)
            return

        tool_outputs = list(response.output)
        new_tool_executed = False

        for call in function_calls:
            print(f"\nExecuting tool: {call.name}")

            if call.name in executed_tools:
                tool_result = cached_tool_results[call.name]
                print("Already executed; reusing the previous result.")

            else:
                function = available_functions.get(call.name)

                if function is None:
                    tool_result = {
                        "status": "error",
                        "error": "Unknown tool requested."
                    }
                    print("Tool execution failed.")

                else:
                    try:
                        result = function()
                        is_valid, validation_message = (
                            validate_tool_result(call.name, result)
                        )

                        if is_valid:
                            tool_result = {
                                "status": "success",
                                "validation": validation_message,
                                "data": result
                            }
                            print("Tool execution successful.")
                            print("Validation:", validation_message)
                        else:
                            tool_result = {
                                "status": "error",
                                "validation": validation_message,
                                "error": "Tool returned an invalid result."
                            }
                            print("Tool result validation failed.")
                            print("Reason:", validation_message)

                    except Exception as error:
                        tool_result = {
                            "status": "error",
                            "error": str(error)
                        }
                        print("Tool execution failed.")
                        print("Reason:", error)

                executed_tools.add(call.name)
                cached_tool_results[call.name] = tool_result
                analysis_results[call.name] = tool_result
                new_tool_executed = True

            tool_outputs.append({
                "type": "function_call_output",
                "call_id": call.call_id,
                "output": json.dumps(tool_result)
            })

        # If the model only requested tools already executed, ask it
        # for a final report with further tool use disabled.
        if not new_tool_executed:
            final_instructions = instructions + """

            FINAL RESPONSE:
            All requested analysis tools have already been executed.
            Do not request additional tools. Produce the final report
            using only the supplied results. Identify any analysis
            that was not performed.
            """

            try:
                final_response = client.responses.create(
                    model=MODEL,
                    instructions=final_instructions,
                    input=tool_outputs,
                    tools=[]
                )
                finish_report(final_response)
            except Exception as error:
                report_api_error(error)
            return

        try:
            response = client.responses.create(
                model=MODEL,
                instructions=instructions,
                input=tool_outputs,
                tools=tools
            )
        except APIStatusError as error:
            report_api_error(error)
            return
        except Exception as error:
            report_api_error(error)
            return

    # Fallback: produce a report instead of ending silently.
    final_instructions = instructions + """

    FINAL RESPONSE:
    The analysis tool-call budget has been reached.
    Do not request additional tools. Produce the best possible
    report using the successful results already supplied.
    Identify any requested analysis that was not completed.
    """

    try:
        final_response = client.responses.create(
            model=MODEL,
            instructions=final_instructions,
            input=response.output,
            tools=[]
        )
        finish_report(final_response)
    except Exception as error:
        report_api_error(error)


# ==========================================
# 8. MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    print("================================")
    print("       AI WIRESHARK AGENT")
    print("================================")

    capture_path = input(
        "\nEnter the path to your packet capture "
        "(.pcap, .pcapng, or .cap):\n> "
    ).strip().strip('"')

    capture_file = Path(capture_path)

    # Validate the selected capture.
    if not capture_file.is_file():

        print("\nError: Capture file does not exist.")

    elif capture_file.suffix.lower() not in [
        ".pcap", ".pcapng", ".cap"
    ]:

        print("\nError: Unsupported capture file format.")

    else:

        print(f"\nSelected capture: {capture_file}")

        request = input(
            "\nWhat would you like me to investigate?\n> "
        )

        run_agent(request, str(capture_file))
