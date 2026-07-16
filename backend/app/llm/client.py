#backend/app/llm/client.py
import os
from openai import APITimeoutError, OpenAI, OpenAIError


class LLMServiceError(RuntimeError):
    """The configured model service could not complete a request."""


class LLMTimeoutError(LLMServiceError):
    """The local model exceeded the configured response deadline."""

client = OpenAI(
    api_key=os.environ.get("OPENAI_API_KEY", "ollama"),
    base_url=os.environ.get("OPENAI_BASE_URL", "http://ollama:11434/v1"),
    timeout=float(os.environ.get("LLM_TIMEOUT_SECONDS", "180")),
    # A retry doubles the waiting time and repeats an expensive local inference.
    max_retries=0,
)

def ask_llm(
    system_prompt: str,
    user_prompt: str,
    *,
    temperature: float = 0.0,
    max_tokens: int = 96,
) -> str:
    try:
        response = client.chat.completions.create(
            model=os.environ.get("LLM_MODEL", "qwen2.5:0.5b"),
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            max_tokens=max_tokens,
            temperature=temperature,
        )
    except APITimeoutError as exc:
        raise LLMTimeoutError("Local model request timed out") from exc
    except OpenAIError as exc:
        raise LLMServiceError("Local model request failed") from exc

    return response.choices[0].message.content or ""
