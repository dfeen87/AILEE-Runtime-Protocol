"""Numbered navigation aliases for the private disposable research labs."""
OFFLINE_MENU = (
    "\n1. Wallet review instructions (wallet — no signing or broadcast)\n"
    "2. Mine two disposable regtest blocks after submission (mine)\n"
    "3. View local test chain tips (tip)\n"
    "0. Stop private session (quit)\nSelect: "
)
STREAMLINED_MENU = "\n0. Stop private session (quit)\nSelect: "

def offline_choice(value):
    return {"1": "wallet", "2": "mine", "3": "tip", "0": "quit"}.get(value.strip(), value.strip())

def streamlined_stop(value):
    return value.strip() in ("", "0", "quit", "exit")
