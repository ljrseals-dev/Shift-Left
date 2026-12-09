"""
Concrete inference backends.

OpenAICompatibleWorker speaks the OpenAI-style /v1/chat/completions protocol
that llama.cpp-server, vLLM, Ollama, LM Studio and TGI all expose.

  grammar_mode="json_schema": sends `response_format: json_schema` (strict)
      so the engine's grammar sampler enforces structure.
  grammar_mode="none":        grammar-less. The schema is embedded in the
      prompt, output is extracted from whatever the model wrote, then
      re-validated and retried statelessly. Works with ANY model, including
      engines without structured output, at the cost of extra retries.

Security defaults: loopback-only endpoint unless allow_remote=True (so source
code never leaves the machine by accident), API key from an env var (never a
CLI argument), explicit timeouts, bounded response size, redirects refused.
"""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from .router import HarnessFault, ModelProcessConfig, ModelWorkerProcess

MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # refuse: a redirect could leave loopback
        return None


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class OpenAICompatibleWorker(ModelWorkerProcess):
    def __init__(self, config: ModelProcessConfig, base_url: str = "http://127.0.0.1:8080/v1",
                 api_key_env: str = "STACKALIGN_API_KEY", allow_remote: bool = False,
                 timeout: float = 120.0):
        super().__init__(config)
        u = urllib.parse.urlparse(base_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise HarnessFault(f"bad base_url {base_url!r}")
        if not allow_remote and not _is_loopback(u.hostname):
            raise HarnessFault(
                f"refusing non-loopback endpoint {u.hostname!r}: source code would leave this host. "
                "Pass --allow-remote only for a provider you are permitted to send this code to.")
        if u.scheme == "http" and not _is_loopback(u.hostname):
            raise HarnessFault("remote endpoints must use https")
        self.base_url = base_url.rstrip("/")
        self.api_key = os.environ.get(api_key_env, "")
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _execute_constrained_call(self, *, system_role: str, user_payload: str, json_schema: Any,
                                  temperature: float, seed: int) -> str:
        sys_msg = system_role
        body = {
            "model": self.config.model_id, "temperature": temperature, "seed": seed,
            "max_tokens": self.config.max_output_tokens,
            "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_payload}],
        }
        if self.config.grammar_mode == "json_schema":
            body["response_format"] = {"type": "json_schema",
                                       "json_schema": {"name": "state_output", "strict": True, "schema": json_schema}}
        else:
            body["messages"][0]["content"] += (
                "\n\nRespond with ONE JSON object and nothing else, matching this JSON Schema:\n"
                + json.dumps(json_schema, separators=(",", ":")))
        req = urllib.request.Request(
            self.base_url + "/chat/completions", data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json",
                     **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})})
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                data = resp.read(MAX_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise HarnessFault(f"backend unreachable: {exc}") from exc
        if len(data) > MAX_RESPONSE_BYTES:
            raise HarnessFault("backend response too large")
        try:
            return json.loads(data)["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, json.JSONDecodeError) as exc:
            raise HarnessFault(f"malformed backend response: {exc}") from exc
