
import json

from openai import OpenAI, APIStatusError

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

#DNS_CAPTURE = "data/captures/dns.cap"
#TCP_CAPTURE = "data/captures/tcp-ecn-sample.pcap"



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
# 3. AVAILABLE PYTHON FUNCTIONS
# ==========================================

available_functions = {
    "analyze_dns": analyze_dns,
    "analyze_retransmissions": analyze_retransmissions,
    "analyze_handshakes": analyze_handshakes,
    "analyze_conversations": analyze_conversations,
    "analyze_protocols": analyze_protocols,
    "analyze_ip_activity": analyze_ip_activity,
}


# ==========================================
# 4. AI TOOL DEFINITIONS
# ==========================================

tools = [
    {
        "type": "function",
        "name": "analyze_dns",
        "description": (
            "Analyze DNS queries, responses, and frequently "
            "queried domains in the sample DNS capture."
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
            "Analyze the TCP sample capture for retransmissions."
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
            "Analyze TCP handshake activity in the sample "
            "TCP capture. Identify SYN requests and SYN-ACK "
            "responses."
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
            "Summarize TCP network conversations, endpoints, "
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
        "Analyze the distribution of network protocols "
        "in the TCP sample capture. Return the total "
        "number of packets and the count and percentage "
        "of each identified protocol."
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
        "Analyze IP address activity in the TCP sample capture. "
        "Identify unique IP addresses, packets sent, packets "
        "received, and total packet appearances for each address."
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

def run_agent(user_request):

    instructions = """
    You are an AI network analysis assistant.

    Investigate network activity using the available
    Python analysis tools.

    1. Understand the user's request.
    2. Select the appropriate analysis tool.
    3. Execute the requested analysis.
    4. Interpret the actual results.
    5. Explain your findings clearly.

    Never invent packet counts, IP addresses,
    domains, or network findings.

    Distinguish observations from conclusions.
    If the available tools cannot answer a question,
    explain the limitation.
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

    for iteration in range(5):

        function_calls = [
            item for item in response.output
            if item.type == "function_call"
        ]

        # No more tool calls: display final answer.
        if not function_calls:
            print("\nAgent Analysis:")
            print(response.output_text)
            return

        # Preserve the previous response items.
        tool_outputs = list(response.output)

        # Execute requested Python functions.
        for call in function_calls:

            print(f"\nExecuting tool: {call.name}")

            function = available_functions.get(call.name)

            if function is None:
                result = {
                    "error": "Unknown tool requested."
                }

            else:
                try:
                    result = function()

                except Exception as error:
                    result = {
                        "error": str(error)
                    }

            print("Tool execution completed.")

            tool_outputs.append({
                "type": "function_call_output",
                "call_id": call.call_id,
                "output": json.dumps(result)
            })

        # Send tool results back to the AI.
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

    print("\nThe agent reached its tool-call limit.")


# ==========================================
# 8. MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    print("================================")
    print("       AI WIRESHARK AGENT")
    print("================================")

    request = input(
        "\nWhat would you like me to investigate?\n> "
    )

    run_agent(request)
