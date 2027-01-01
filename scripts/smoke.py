"""Offline v9 host double. Only synthetic requests, no network, no real keys."""

import base64
import json
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


class Host:
    def __init__(self, package, directory, state):
        self.state = state
        self.calls = -1
        self.forwarded = 0
        self.unavailable = False
        self.fail_write = False
        self.stall_write = False
        self.drop_ack = False
        self.stall_read = False
        self.directory_offline = False
        with tarfile.open(package) as tar:
            manifest = json.load(tar.extractfile("plugin.json"))
            exe = Path(directory) / "guard"
            exe.write_bytes(tar.extractfile(manifest["main"]).read())
            exe.chmod(0o700)
        assert manifest["package"]["protocolVersion"] == 9
        assert manifest["contributes"]["middleware"]["version"] == 7
        assert manifest["engines"]["codex-proxy-rs"] == ">=3.70.0"
        self.process = subprocess.Popen(
            [exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        self.identity = dict(instance_id="test", generation=1, incarnation="test")
        self.send(
            dict(type="hello"),
            dict(
                **self.identity,
                protocol_version=9,
                artifact_sha256="a" * 64,
                plugin_id="guoyi.content-guard",
                configuration={},
                contributes=manifest["contributes"],
            ),
        )
        ready, _, _ = self.read()
        assert ready["type"] == "ready" and ready["protocol_version"] == 9

    def send(self, meta, params=None, payload=b"", context=None):
        if params is not None:
            data = json.dumps(params).encode()
            meta["data_bytes"] = len(data)
            payload = data + payload
        if context is not None:
            ctx = json.dumps(context).encode()
            meta["context_bytes"] = len(ctx)
            payload = ctx + payload
        head = json.dumps(meta).encode()
        self.process.stdin.write(
            struct.pack(">IQ", len(head), len(payload)) + head + payload
        )
        self.process.stdin.flush()

    def read(self):
        stream = self.process.stdout
        h, n = struct.unpack(">IQ", stream.read(12))
        header = json.loads(stream.read(h))
        m = header.get("data_bytes", 0)
        return header, json.loads(stream.read(m)) if m else None, stream.read(n - m)

    def invoke(self, method, params, body=b""):
        self.calls += 2
        stage = "request" if method == "middleware.handle" else "management"
        if method == "management.register":
            stage = "registration"
        ctx = dict(
            **self.identity,
            call_id=self.calls,
            stage=stage,
            timeout_ms=200 if self.stall_write or self.drop_ack or self.stall_read else 5000,
            resource_stream=stage == "request",
            resource_scope_id=str(self.calls),
            request_id="test",
        )
        self.send(
            dict(type="call", id=self.calls, method=method), params, body, context=ctx
        )
        if stage == "request":
            self.send(dict(type="credit", id=self.calls, bytes=65536, frames=2))
        while True:
            msg, data, payload = self.read()
            kind = msg["type"]
            if kind in ("suspend", "callback_consumed", "end"):
                continue
            if kind == "resume":
                self.send(dict(type="resumed", id=msg["id"], epoch=msg["epoch"]))
                continue
            if kind in ("result", "error"):
                assert msg["id"] == self.calls
                return msg, data, payload
            assert kind == "callback", kind
            op = msg["method"]
            if (self.stall_write and op == "host.state.put") or (self.stall_read and op == "host.state.get"):
                continue
            if op == "host.middleware.next":
                self.forwarded += 1
                assert data["body"] == "preserve" and not payload
                out = dict(response="mock", protocol=params["protocol"], status=200)
            elif self.unavailable or (self.fail_write and op == "host.state.put") or (op == "host.keys.list" and self.directory_offline):
                self.send(
                    dict(type="error", id=msg["id"]),
                    dict(code="fault", message="offline", send_state="not_sent"),
                )
                continue
            elif op == "host.keys.list":
                assert method == "management.handle" and not payload
                if data.get("cursor") is None:
                    out = dict(keys=[dict(id="unused", name="Unrelated", enabled=True)], next_cursor="page2")
                else:
                    assert data["cursor"] == "page2"
                    out = dict(keys=[dict(id="mock", name="Team A", enabled=True),
                                     dict(id="manual", name="Team B", enabled=False)], next_cursor=None)
            elif op == "host.state.get":
                out = dict(record=self.state.get(data["key"]))
            else:
                assert op == "host.state.put", op
                key = data["key"]
                v = self.state.get(key, {}).get("version")
                if v != data["expected_version"]:
                    self.send(
                        dict(type="error", id=msg["id"]),
                        dict(code="conflict", message="conflict", send_state="not_sent"),
                    )
                    continue
                out = dict(version=(v or 0) + 1)
                self.state[key] = dict(**out, value=data["value"], schema_version=1)
                if self.drop_ack:
                    self.drop_ack = False
                    continue
            self.send(dict(type="result", id=msg["id"]), out)

    def api(self, path, body=None, status=200):
        meta, data, payload = self.invoke(
            "management.handle",
            dict(
                method="GET" if body is None else "POST",
                path="api/" + path,
                query="",
                content_type=None if body is None else "application/json",
            ),
            json.dumps(body).encode() if body is not None else b"",
        )
        assert meta["type"] == "result" and data["status"] == status, (meta, data)
        return json.loads(payload)

    def check(
        self,
        body,
        allowed=False,
        transport="http_json",
        endpoint="/v1/responses",
        key="mock",
        code="content_guard_blocked",
        headers=(),
    ):
        before = self.forwarded
        if not isinstance(body, bytes):
            body = b"" if body is None else json.dumps(body).encode()
        meta, out, _ = self.invoke(
            "middleware.handle",
            dict(
                mount="request",
                headers=[dict(name=k, value=base64.b64encode(v.encode()).decode()) for k, v in headers],
                request_id="test",
                client_key_id=key,
                settings_sources={},
                account_group_ids=[],
                account_relation="unknown",
                operation="query"
                if endpoint == "/v1/models"
                else "generate_image"
                if endpoint.startswith("/v1/images/")
                else "search"
                if endpoint.endswith("search")
                else "generate",
                model="test",
                endpoint=endpoint,
                protocol={
                    "/v1/chat/completions": "chat_completions",
                    "/v1/messages": "anthropic",
                }.get(endpoint, "openai"),
                transport=transport,
            ),
            body,
        )
        assert self.forwarded == before + int(allowed)
        if allowed:
            assert out and out["response"] == "mock", meta
        else:
            assert meta["type"] == "result" and not out.get("response"), meta
            assert out["status"] == 400, out
            framing = "json_document" if transport == "web_socket" else "raw_bytes"
            assert out["body"] == {"kind": "stream", "framing": framing}
            if transport != "web_socket":
                assert any(header["name"] == "content-type" and base64.b64decode(header["value"], validate=True) == b"application/json"
                           for header in out["header_mutations"])
            if transport == "web_socket":
                frame, _, wire = self.read()
                assert frame["type"] == "stream" and frame["id"] == self.calls
                assert wire[:14] == b"GMB1" + bytes(10)
                created = json.loads(wire[14:])
                assert created["type"] == "response.created" and created["response"]["status"] == "in_progress"
            frame, _, wire = self.read()
            assert frame["type"] == "stream" and frame["id"] == self.calls
            assert wire[:14] == b"GMB1" + bytes(9) + bytes([1])
            body = json.loads(wire[14:])
            error = body["error"]
            if transport == "web_socket":
                assert body["type"] == "error" and body["status"] == out["status"]
                assert body["headers"]["x-request-id"] == body["request_id"] == "test"
                assert body["response"]["id"] == created["response"]["id"]
                assert body["response"]["status"] == "failed" and body["response"]["error"] == error
            assert error["code"] == code and error["message"], error
            end, _, _ = self.read()
            assert end["type"] == "end" and end["id"] == self.calls and end["data_bytes"] == 0

    def close(self):
        self.send(dict(type="shutdown"))
        assert self.process.wait(5) == 0


def test(package):
    with tempfile.TemporaryDirectory() as d:
        state = {}
        h = Host(package, d, state)
        snapshot = h.api("snapshot")
        registration = json.loads(h.invoke("management.register", {})[2])
        assert registration["pages"][0]["entry"] == "web/index.html"
        assert len(registration["resources"]) == 3
        p = snapshot["policy"]
        assert p["captureContext"] is True
        p["captureContext"] = False
        strict = Path(__file__).resolve().parents[1] / "rules/strict.json"
        if strict.exists():
            rules = json.loads(strict.read_text(encoding="utf-8"))
            policy = dict(p, rules=rules)
            for item in rules:
                if item["enabled"] and item["kind"] != "regex":
                    text = item["value"].replace("|", " ")
                    assert h.api("preview", dict(policy=policy, text=text))["hit"]
            assert (
                h.api(
                    "preview",
                    dict(policy=policy, text="Please update the weather widget."),
                )["hit"]
                is None
            )
        p["rules"] = [
            dict(
                id="TEST",
                category="demo",
                kind="keyword",
                value="bluebird",
                enabled=True,
            )
        ]
        assert h.api("preview", dict(policy=p, text="BlueBird"))["hit"] == "TEST"
        assert h.api("save", dict(version=0, policy=p))["version"] == 1
        h.api("save", dict(version=0, policy=p), 409)
        h.check(None, True, endpoint="/v1/models")
        h.check(None, code="content_guard_uninspectable")
        h.check({"input": "hello"}, key="", allowed=True)
        h.check({"input": "hello"}, True)
        h.check({"input": "hello"}, True, transport="http_sse")
        image = {"type": "input_image", "image_url": "data:image/png;base64,bluebird"}
        text = {"type": "input_text", "text": "hello"}
        mixed = {"input": [{"role": "user", "content": [text, image]}]}
        h.check(mixed, True)
        text["text"] = "bluebird 1"
        h.check(mixed)
        event = h.api("snapshot")["ledger"]["events"][0]
        assert event["rule"] == "TEST" and event["counted"] and event["source"] == "input"
        assert event["detail"] == {"kind": "keyword", "value": "bluebird"}
        mixed["input"][0]["content"].reverse()
        h.check(mixed)
        assert not h.api("snapshot")["ledger"]["events"][0]["counted"]
        h.check({"input":[{"role":"user","content":"bluebird"},{"type":"function_call_output","output":"bluebird"}]},True)
        h.check({"input":"ok","metadata":{"note":"bluebird"},"instructions":"bluebird"},True)
        h.check(
            {"messages": [{"role": "assistant", "content": "bluebird"}]},
            allowed=True, endpoint="/v1/chat/completions",
        )
        h.check(
            {"messages": [{"role": "assistant", "content": "bluebird"}]},
            allowed=True, endpoint="/v1/messages",
        )
        h.check({"input": "bluebird 1"})
        h.check({"input": "Blue Bird  1"}, transport="http_sse")
        assert not h.api("snapshot")["ledger"]["events"][0]["counted"]
        h.check({"input": "bluebird 2"}, transport="web_socket")
        h.check({"input": "hello"}, True, transport="web_socket")
        h.check(
            {"commands": {"search_query": [{"q": "bluebird 3"}]}},
            endpoint="/v1/alpha/search",
        )
        h.check({"input": "hello"}, code="content_guard_key_paused")
        h.check({"input": "hello"}, transport="web_socket", code="content_guard_key_paused")
        assert "bluebird 1" not in json.dumps(state["ledger"]).lower()
        assert all("context" not in e.get("detail", {}) for e in state["ledger"]["value"]["events"])
        h.close()
        h = Host(package, d, state)
        h.api("ban", dict(key="manual", minutes=1))
        snapshot = h.api("snapshot")
        assert snapshot["keyNames"] == {"mock": "Team A", "manual": "Team B"}
        h.directory_offline = True
        fallback = h.api("snapshot")
        assert snapshot["keyNamesComplete"] and not fallback["keyNamesComplete"]
        assert fallback["keyNames"] == {} and fallback["ledger"] == snapshot["ledger"]
        h.directory_offline = False
        h.api("release", dict(key="manual"))
        assert h.api("snapshot")["keyNames"] == {"mock": "Team A"}
        ledger = snapshot["ledger"]
        assert "strikes" not in ledger and "mock" in ledger["bans"]
        assert sum(e["counted"] for e in ledger["events"]) == 3
        h.check({"input": "hello"}, code="content_guard_key_paused")
        h.api("release", dict(key="mock"))
        h.check({"input": "hello"}, True)
        h.api("ban", dict(key="mock", minutes=1))
        h.check({"input": "hello"}, code="content_guard_key_paused")
        h.check({"input": "hello"}, True, key="other")
        state["ledger"]["value"]["bans"]["mock"] = 1
        h.check({"input": "hello"}, True)
        h.check({"input":"bluebird one"}, key="other")
        before = h.api("snapshot")
        h.api("ban", dict(key="manual", minutes=1))
        h.api("clear-events",dict(ledgerVersion=before["ledgerVersion"]),400)
        h.api("clear-events",dict(ledgerVersion=h.api("snapshot")["ledgerVersion"]))
        after = h.api("snapshot")
        assert after["keyNames"] == {"manual": "Team B"}
        assert not after["ledger"]["events"] and after["ledger"]["total"] == 0
        assert "manual" in after["ledger"]["bans"] and state["ledger"]["value"]["strikes"]["other"]
        h.check({"input":"bluebird two"},key="other")
        current = h.api("snapshot")
        h.api("reset-penalties",dict(ledgerVersion=current["ledgerVersion"]))
        reset = h.api("snapshot")
        assert not reset["ledger"]["bans"] and not state["ledger"]["value"].get("strikes")
        assert reset["ledger"]["events"] == current["ledger"]["events"] and reset["policy"] == p
        enabled = p.copy()
        del enabled["captureContext"]  # 旧配置缺少开关时采用默认值
        version = h.api("save", dict(version=reset["version"], policy=enabled))["version"]
        h.check({"input": "前" * 54 + "Ｂlue Bird" + "后" * 51})
        detail = h.api("snapshot")["ledger"]["events"][0]["detail"]
        assert detail["context"] == dict(before="前"*50, matched="Blue Bird", after="后"*50)
        h.api("save", dict(version=version, policy=p))
        h.check({"input": "private BlueBird"})
        events = h.api("snapshot")["ledger"]["events"]
        assert "context" not in events[0]["detail"] and events[1]["detail"] == detail
        assert "private" not in json.dumps(state["ledger"])
        before = h.api("snapshot")
        assert before["skipped"] == 0
        h.fail_write = True
        for transport in ("http_json", "http_sse", "web_socket"):
            h.check({"messages": [{"role": "user", "content": "bluebird"},
                                  {"role": "user", "content": "today"}]},
                    transport=transport, key="failed", allowed=True)
        h.fail_write = False
        after = h.api("snapshot")
        assert after["ledger"] == before["ledger"] and after["skipped"] == 3
        h.stall_write = True
        h.check({"input": "bluebird"}, key="failed", allowed=True)
        h.stall_write = False
        stalled = h.api("snapshot")
        assert stalled["skipped"] == 4 and stalled["ledger"] == before["ledger"]
        h.drop_ack = True
        h.check({"input": "bluebird"}, allowed=True, key="failed")
        assert not h.drop_ack
        h.stall_read = True
        h.check({"input": "bluebird"}, allowed=True, key="failed")
        h.stall_read = False
        h.unavailable = True
        for transport in ("http_json", "http_sse", "web_socket"):
            h.check({"input": "bluebird"}, transport=transport, key="failed", allowed=True)
        h.unavailable = False
        final = h.api("snapshot")
        assert final["skipped"] == 9
        assert final["ledger"] == before["ledger"]
        assert final["denied"] == before["denied"] and final["checked"] == before["checked"]
        assert "failed" not in state["ledger"]["value"].get("strikes", {})
        h.check({"input": "bluebird"}, key="failed")
        assert h.api("snapshot")["ledger"]["events"][0]["counted"]
        # 审批命中仍拒绝并记事件，不占用普通用户的去重或处罚窗口。
        agent = "x-openai-subagent"
        turn = "x-codex-turn-metadata"
        review = {agent: "guardian", turn: json.dumps({"thread_source": "guardian_review"})}
        for name, metadata, transport in [
            ("reviewer", review, "http_json"),
            ("classifier", {agent: "guardian", turn: json.dumps({"thread_source": "guardian_classifier"})}, "http_sse"),
            ("housekeeper", {agent: "guardian", turn: json.dumps({"turn_trigger": "guardian_housekeeper"})}, "web_socket"),
        ]:
            body = {"input": "bluebird " + name}
            headers = ()
            if transport == "http_sse":
                headers = metadata.items()
            else:
                body["client_metadata"] = metadata
            h.check(body, key="review", transport=transport, headers=headers)
            ledger = h.api("snapshot")["ledger"]
            event = ledger["events"][0]
            assert event["origin"] == name and not event["counted"]
            assert event["source"] == "input" and "review" not in ledger["bans"]
            assert "review" not in state["ledger"]["value"].get("strikes", {})
        h.check({"input": "bluebird reviewer"}, key="review")
        assert h.api("snapshot")["ledger"]["events"][0]["counted"]
        for i, (origin, metadata, headers, transport) in enumerate([
            ("dialogue", {}, review.items(), "web_socket"),
            ("agent", {agent: "collab_spawn"}, (), "http_json"),
            ("unknown", review, [(agent, "collab_spawn")], "http_json"),
            ("unknown", {agent: "guardian"}, [(turn, review[turn])], "http_json"),
            ("unknown", review, [(agent, "guardian")] * 2, "http_json"),
            ("unknown", review, [("x-codex-guardian", "classifier")], "http_json"),
            ("unknown", {agent: "guardian", turn: "bad"}, (), "http_json"),
            ("unknown", ["guardian", review[turn]], (), "http_json"),
            ("unknown", review, [(turn, json.dumps({"turn_trigger": "guardian_classifier"}))], "http_json"),
        ]):
            h.check({"input": "bluebird", "client_metadata": metadata},
                    key=f"ordinary-{i}", headers=headers, transport=transport)
            event = h.api("snapshot")["ledger"]["events"][0]
            assert event["origin"] == origin and event["counted"]
        h.api("ban", dict(key="review", minutes=1))
        h.check({"input": "hello", "client_metadata": review}, key="review", code="content_guard_key_paused")

        # 两个图片接口只检查暂停状态，不能写入内容事件或处罚
        before = h.api("snapshot")
        prompt = {"prompt": "bluebird"}
        for endpoint in ("/v1/images/generations", "/v1/images/edits"):
            h.check(prompt, True, endpoint=endpoint, key="images")
            h.check(prompt, endpoint=endpoint, key="review", code="content_guard_key_paused")
        upload = (
            b'--edit\r\nContent-Disposition: form-data; name="prompt"\r\n\r\nbluebird\r\n'
            b'--edit\r\nContent-Disposition: form-data; name="image"; filename="sample.png"\r\n'
            b'Content-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\xff\r\n--edit--\r\n'
        )
        h.check(upload, True, endpoint="/v1/images/edits", key="images",
                headers=[("Content-Type", "multipart/form-data; boundary=edit")])
        after = h.api("snapshot")
        assert after["ledgerVersion"] == before["ledgerVersion"]
        assert after["skipped"] == before["skipped"]
        h.check(prompt, endpoint="/v1/images/edits/extra", key="images")
        h.check(prompt, endpoint="/v1/responses", key="images")
        h.close()
        print(
            "PASS: HTTP 400, fail-open, SSE, WebSocket, no next on reject, CAS, restart, isolation, Guardian attribution, image endpoints and Key pauses"
        )


if __name__ == "__main__":
    signal.alarm(30)
    test(sys.argv[1])
