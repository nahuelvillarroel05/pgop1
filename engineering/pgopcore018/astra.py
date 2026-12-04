"""Request a read-only review; persist the selected runtime context and usage."""
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys

MODEL = "gpt-6.2-astra"
EFFORT = "xhigh"


def audit(prompt, out, model=MODEL, effort=EFFORT, extra=(), shell=False):
    out.mkdir(mode=0o700)
    started = datetime.now(UTC)
    (out / "PACKET.txt").write_text(prompt, encoding="utf-8")
    log = out / "EVENTS.jsonl"
    final = out / "ANSWER.txt"
    dispatch = dict(started=started.isoformat(), requested_model=model, requested_effort=effort,
                    packet_sha256=sha256(prompt.encode()).hexdigest())
    (out / "DISPATCH.json").write_text(json.dumps(dispatch))
    args = ["codex", "exec", "--json", "--sandbox", "read-only", "--skip-git-repo-check",
            "--ignore-user-config"]
    features = ["multi_agent", "plugins", "apps", "memories", "skill_search", "hooks"]
    if not shell:
        features += ["shell_tool", "unified_exec"]
    for feature in features:
        args += ["--disable", feature]
    args += ["--enable", "skip_host_skill_discovery", "-c", 'web_search="disabled"',
             "-c", "project_doc_max_bytes=0", "-m", model, "-c",
             "model_reasoning_effort=" + effort, "--output-last-message", str(final),
             *extra, "-"]
    env = {k: v for k, v in os.environ.items() if k not in ("OPENAI_API_KEY", "CODEX_API_KEY")}
    code = None
    with log.open("x") as stdout, (out / "STDERR.log").open("x") as stderr:
        try:
            result = subprocess.run(args, cwd=out, env=env, input=prompt,
                                    text=True, stdout=stdout, stderr=stderr, timeout=360)
            code = result.returncode
        except subprocess.TimeoutExpired:
            code = "TIMEOUT"
    events = []
    for line in log.read_text().splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    thread = [e.get("thread_id") for e in events if e.get("type") == "thread.started"]
    usage = [e["usage"] for e in events if e.get("type") == "turn.completed"]
    context = []
    if len(thread) == 1 and re.fullmatch(r"[0-9a-fA-F-]{36}", thread[0]):
        sessions = Path(env.get("CODEX_HOME", str(Path.home() / ".codex"))) / "sessions"
        days = ((started + timedelta(days=d)).strftime("%Y/%m/%d") for d in (-1, 0, 1))
        files = [p for day in days for p in (sessions / day).glob(f"*{thread[0]}.jsonl")]
        if len(files) == 1:
            with files[0].open(encoding="utf-8") as source:
                for line in source:
                    event = json.loads(line)
                    if event.get("type") == "turn_context":
                        keys = ("model", "effort", "reasoning_effort")
                        context.append({k: event["payload"][k] for k in keys if k in event["payload"]})
    observed = {c.get("model") for c in context}
    efforts = {c.get("effort", c.get("reasoning_effort")) for c in context}
    item_types = sorted({e.get("item", {}).get("type", "") for e in events
                         if e.get("type") in ("item.started", "item.completed")})
    unexpected = set(item_types) - {"agent_message", "reasoning", "plan", "error", "mcp_tool_call"}
    report = dict(dispatch, code=code, observed=context, thread=thread, usage=usage,
                  item_types=item_types, finished=datetime.now(UTC).isoformat(),
                  qualified=(code == 0 and observed == {model} and efforts == {effort}
                             and len(usage) == 1 and final.is_file() and not unexpected),
                  answer_sha256=sha256(final.read_bytes()).hexdigest() if final.is_file() else None)
    (out / "RUNTIME.json").write_text(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    result = audit(Path(sys.argv[1]).read_text(), Path(sys.argv[2]))
    raise SystemExit(not result["qualified"])
