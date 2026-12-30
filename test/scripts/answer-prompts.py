"""Run a command in a pseudo-terminal and answer its prompts.

Usage: answer-prompts.py COMMAND [ARG...] -- ANSWER...

Each answer is typed once the output has been quiet for a moment. "y" and "n"
are typed as they are, because those prompts take one key. A leading "=" clears
the suggested text first. Everything else ends with Enter.
"""

import os
import pty
import select
import sys
import time

split = sys.argv.index("--")
command, answers = sys.argv[1:split], sys.argv[split + 1 :]

pid, fd = pty.fork()
if pid == 0:
    os.execvp(command[0], command)

deadline = time.monotonic() + 30
quiet_since = time.monotonic()
seen_output = False
while True:
    if time.monotonic() > deadline:
        os.kill(pid, 9)
        sys.exit("timed out waiting for the command")
    if select.select([fd], [], [], 0.05)[0]:
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        os.write(1, data)
        # Prompts ask the terminal for the cursor position
        if b"\x1b[6n" in data:
            os.write(fd, b"\x1b[1;1R")
        quiet_since = time.monotonic()
        seen_output = True
    elif answers and seen_output and time.monotonic() - quiet_since > 0.4:
        answer = answers.pop(0)
        if answer.startswith("="):
            os.write(fd, b"\x7f" * 20)
            answer = answer[1:]
        os.write(fd, answer.encode() if answer in ("y", "n") else answer.encode() + b"\r")
        quiet_since = time.monotonic()
        seen_output = False

sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
