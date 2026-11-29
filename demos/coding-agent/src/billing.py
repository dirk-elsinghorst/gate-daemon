"""Nightly billing export (demo fixture for gate-daemon's coding-agent demo)."""

DEFAULT_CURRENCY = "USD"


def export_invoice(invoice: dict[str, object]) -> str:
    """Format one invoice line for the nightly export."""
    amount = float(str(invoice["amount"]))
    currency = invoice.get("currency") or DEFAULT_CURRENCY
    return f"{amount:.2f} {currency}"
