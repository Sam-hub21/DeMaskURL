import os
from dotenv import load_dotenv

load_dotenv()

def explain_with_gemini(scan_result: dict) -> str:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return "GEMINI_API_KEY not found in .env file. Add it to enable AI analysis."

    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        prompt = (
            "You are a cybersecurity analyst. Briefly explain in 3-4 bullet points "
            "why this URL received its risk score and what a user should do.\n\n"
            f"Scan Data: {scan_result}"
        )
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt
        )
        return response.text.strip()
    except Exception as e:
        return f"AI analysis failed: {e}"
