"""Text art and a spinner for the terminal."""
import itertools
import os
import sys
import threading
from contextlib import contextmanager

BANNER = r"""
    _______  __ ____  ____  _____ __  ______  ______
   / ____/ |/ // __ \/ __ \/ ___// / / / __ \/ ____/
  / __/  |   // /_/ / / / /\__ \/ / / / /_/ / __/
 / /___ /   |/ ____/ /_/ /___/ / /_/ / _, _/ /___
/_____//_/|_/_/    \____//____/\____/_/ |_/_____/
   ________  ________________ __
  / ____/ / / / ____/ ____/ //_/
 / /   / /_/ / __/ / /   / ,<
/ /___/ __  / /___/ /___/ /| |
\____/_/ /_/_____/\____/_/ |_|

  [ passive recon | local AI | no scanning ]
  made by dedsn4keisonline (github.com/dedsn4keisonline)
"""


def show_banner() -> None:
    if not sys.stdout.isatty():  # no color codes in files or pipes
        print(BANNER)
        return
    if os.name == "nt":
        os.system("")  # turns on color support in older Windows consoles
    print(f"\033[38;2;0;255;65m{BANNER}\033[0m")


@contextmanager
def spinner(text: str):
    """Animate while the code inside the with-block runs."""
    if not sys.stdout.isatty():  # no animation when output goes to a file
        yield
        return
    done = threading.Event()

    def spin() -> None:
        for frame in itertools.cycle("|/-\\"):
            print(f"\r[{frame}] {text}", end="", flush=True)
            if done.wait(0.1):
                break

    thread = threading.Thread(target=spin)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join()
        print("\r" + " " * (len(text) + 4) + "\r", end="", flush=True)
