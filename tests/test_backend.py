import json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import pytest
from stackalign.backends import OpenAICompatibleWorker
from stackalign.router import HarnessFault, HarnessState, ModelProcessConfig, TaskEnvelope, state_schemas


class H(BaseHTTPRequestHandler):
    seen = []
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        H.seen.append(body)
        out = json.dumps({"slice_id": "s", "candidates": []})
        if "response_format" not in body:           # grammar-less: model chats around the JSON
            out = "Here you go:\n```json\n" + out + "\n```"
        data = json.dumps({"choices": [{"message": {"content": out}}]}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass


@pytest.fixture
def server():
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/v1"
    srv.shutdown()


@pytest.mark.parametrize("mode", ["json_schema", "none"])
def test_backend_modes(server, mode):
    H.seen.clear()
    cfg = ModelProcessConfig("m", grammar_mode=mode, state_schemas=state_schemas())
    w = OpenAICompatibleWorker(cfg, server); w.start()
    out = w.infer("role", TaskEnvelope("r", HarnessState.THREAT_HUNTER, "s", {"a": 1}))
    assert out == {"slice_id": "s", "candidates": []}
    body = H.seen[0]
    assert body["temperature"] == 0.0 and body["seed"] == 42
    assert ("response_format" in body) == (mode == "json_schema")
    assert "SECURITY BOUNDARY" in body["messages"][0]["content"]


def test_remote_refused_by_default():
    cfg = ModelProcessConfig("m", state_schemas=state_schemas())
    with pytest.raises(HarnessFault):
        OpenAICompatibleWorker(cfg, "https://api.example.com/v1")
    with pytest.raises(HarnessFault):
        OpenAICompatibleWorker(cfg, "http://10.0.0.5:8080/v1", allow_remote=True)  # remote must be https
    OpenAICompatibleWorker(cfg, "https://api.example.com/v1", allow_remote=True)
