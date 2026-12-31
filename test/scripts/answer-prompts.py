"""Run a command in a pseudo-terminal and answer its prompts.

Usage: answer-prompts.py COMMAND [ARG...] -- ANSWER...

Each answer is typed once the output has been quiet for a moment and the prompt
is reading keys. "y" and "n" are typed as they are, because those prompts take
one key. A leading "=" clears the suggested text first. Everything else ends
with Enter.
"""

import os
import pty
import select
import sys
import termios
import time

CTRL_U = b"\x15"

split = sys.argv.index("--")
command, answers = sys.argv[1:split], sys.argv[split + 1 :]

pid, fd = pty.fork()
if pid == 0:
    os.execvp(command[0], command)


def reading_keys():
    """Whether the prompt has the terminal in raw mode.

    It does only while it waits for a key. In between, the terminal edits lines
    itself: it would take a Ctrl-U for its own and never pass it on.
    """
    try:
        return not termios.tcgetattr(fd)[3] & termios.ICANON
    except termios.error:
        # The command has exited; the next read ends the loop
        return False


deadline = time.monotonic() + 30
quiet_since = time.monotonic()
seen_output = False
# The rest of an answer whose Ctrl-U has been typed
rest = None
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
    elif seen_output and time.monotonic() - quiet_since > 0.4 and reading_keys():
        if rest is not None:
            answer, rest = rest, None
        elif answers:
            answer = answers.pop(0)
            if answer.startswith("="):
                # Alone, so that the prompt has handled it before the text
                answer, rest = None, answer[1:]
        else:
            continue
        if answer is None:
            os.write(fd, CTRL_U)
        elif answer in ("y", "n"):
            os.write(fd, answer.encode())
        else:
            os.write(fd, answer.encode() + b"\r")
        quiet_since = time.monotonic()
        seen_output = False

sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
