#!/usr/bin/env python3
"""Minimal MCP stdio client for testing `fnox mcp`.

usage: mcp_client.py FNOX_BIN ELICIT PAGE CALLS

ELICIT is "url" to declare URL-mode elicitation or "none" to declare none.
MCP_CLIENT_ELICIT_ACTION can return "decline", "cancel", or "error" instead
of accepting a page-opening request; in those cases the page is not opened.
PAGE says what to do on the page an elicitation links to: "save:VALUE",
"decline", or "none". CALLS is a JSON list of [tool, arguments] pairs, or the
string "list" to list tools. A call named "$" runs its arguments as a command
between tool calls, in the same session, and prints {"ran": <exit code>}.

Prints one JSON line per call result, then {"page": <status or null>}.
If BEFORE_SUBMIT is set, it runs as a shell command just before the page is
submitted. MCP_CLIENT_FNOX_ARGS adds global flags before `mcp`.

MCP_CLIENT_PROTOCOL=2026-07-28 skips `initialize`, sends the capabilities in
each request's `_meta`, and answers an InputRequiredResult by calling the tool
again. MCP_CLIENT_RETRY=after-page makes that call only once the page has been
submitted.
"""

import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

fnox_bin, elicit, page_action, calls = sys.argv[1:5]

proc = subprocess.Popen(
    [fnox_bin, *os.environ.get("MCP_CLIENT_FNOX_ARGS", "").split(), "mcp"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
)
# Fail fast instead of waiting out request_secret's own timeout
watchdog = threading.Timer(60, proc.kill)
watchdog.daemon = True
watchdog.start()
next_id = 0
page_status = []
page_threads = []
page_reloads = []
tool_returned = threading.Event()
page_submitted = threading.Event()
stateless = os.environ.get("MCP_CLIENT_PROTOCOL") == "2026-07-28"
capabilities = {"elicitation": {"url": {}}} if elicit == "url" else {}
client_info = {"name": "fnox-test", "version": "0"}


def send(message):
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()


def request(method, params):
    global next_id
    next_id += 1
    if stateless:
        meta = {
            "protocolVersion": "2026-07-28",
            "clientCapabilities": capabilities,
            "clientInfo": client_info,
        }
        params = {**params, "_meta": {f"io.modelcontextprotocol/{k}": v for k, v in meta.items()}}
    send({"jsonrpc": "2.0", "id": next_id, "method": method, "params": params})
    return next_id


def fill_page(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=30) as response:
        assert response.status == 200, response.status
    if page_action == "none":
        return
    if page_action == "decline":
        fields = {"action": "decline"}
    else:
        fields = {"value": page_action.split(":", 1)[1], "action": "save"}
    if os.environ.get("BEFORE_SUBMIT"):
        subprocess.run(["sh", "-c", os.environ["BEFORE_SUBMIT"]], stdout=subprocess.DEVNULL, check=True)
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(url))
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(url, data=data, headers={"Origin": origin})
    try:
        with opener.open(req, timeout=60) as response:
            page_status.append(response.status)
            page_submitted.set()
            if os.environ.get("MCP_CLIENT_PAGE_RELOADS"):
                assert "<h1>Saved</h1>" in response.read().decode()
                assert tool_returned.wait(timeout=60), "tools/call did not return"
                for _ in range(int(os.environ["MCP_CLIENT_PAGE_RELOADS"])):
                    with opener.open(url, timeout=30) as reloaded:
                        assert "<h1>Saved</h1>" in reloaded.read().decode()
                        page_reloads.append(reloaded.status)
    except urllib.error.HTTPError as error:
        page_status.append(error.code)
        page_submitted.set()


def open_page(url):
    thread = threading.Thread(target=fill_page, args=(url,))
    thread.start()
    page_threads.append(thread)


def call_tool(name, arguments):
    params = {"name": name, "arguments": arguments}
    response = wait_for(request("tools/call", params))
    result = response.get("result")
    if not result or result.get("resultType") != "input_required":
        return response
    action = os.environ.get("MCP_CLIENT_ELICIT_ACTION", "accept")
    responses = {}
    page_submitted.clear()
    opened = False
    for key, asked in result["inputRequests"].items():
        assert asked["method"] == "elicitation/create", asked
        assert asked["params"]["mode"] == "url", asked
        responses[key] = {"action": action}
        if action == "accept":
            opened = True
            open_page(asked["params"]["url"])
    if os.environ.get("MCP_CLIENT_RETRY") == "after-page":
        # Not the thread: with page reloads it stays until the tool returns
        assert not opened or page_submitted.wait(timeout=60), "page not submitted"
    retry = {**params, "inputResponses": responses, "requestState": result["requestState"]}
    return wait_for(request("tools/call", retry))


def wait_for(request_id):
    for line in proc.stdout:
        message = json.loads(line)
        # 2026-07-28 forbids server-to-client requests
        assert not (stateless and "method" in message and "id" in message), message
        if message.get("method") == "elicitation/create":
            params = message["params"]
            assert params["mode"] == "url", params
            action = os.environ.get("MCP_CLIENT_ELICIT_ACTION", "accept")
            if action == "error":
                send({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32603, "message": "client transport failed"}})
                continue
            send({"jsonrpc": "2.0", "id": message["id"], "result": {"action": action}})
            if action != "accept":
                continue
            open_page(params["url"])
        elif message.get("id") == request_id:
            return message
    raise SystemExit("fnox mcp exited early")


if stateless:
    wait_for(request("server/discover", {}))
else:
    wait_for(
        request(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": capabilities,
                "clientInfo": client_info,
            },
        )
    )
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})

if calls == "list":
    result = wait_for(request("tools/list", {}))
    print(json.dumps([tool["name"] for tool in result["result"]["tools"]]))
else:
    for name, arguments in json.loads(calls):
        if name == "$":
            ran = subprocess.run(arguments, stdout=subprocess.DEVNULL)
            print(json.dumps({"ran": ran.returncode}))
            continue
        response = call_tool(name, arguments)
        tool_returned.set()
        print(json.dumps(response.get("result") or response.get("error")))

for thread in page_threads:
    thread.join()
print(json.dumps({"page": page_status[0] if page_status else None}))
if os.environ.get("MCP_CLIENT_PAGE_RELOADS"):
    print(json.dumps({"reloads": page_reloads}))
proc.stdin.close()
proc.wait(timeout=10)
