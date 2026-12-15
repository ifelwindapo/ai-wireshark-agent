from openai import OpenAI

client = OpenAI()

try:
    response = client.responses.create(
        model="gpt-4.1-mini",
        input="Reply with exactly: Connection successful!"
    )

    print(response.output_text)

except Exception as error:
    print("Error:", type(error).__name__)
    print("Message:", str(error))

    if hasattr(error, "request_id"):
        print("Request ID:", error.request_id)

    if hasattr(error, "response") and error.response:
        print("Status:", error.response.status_code)
        print("Headers:", dict(error.response.headers))
        print("Body:", repr(error.response.text))
