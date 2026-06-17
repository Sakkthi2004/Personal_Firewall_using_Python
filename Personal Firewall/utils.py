import logging
import subprocess

from tkinter import messagebox
from scapy.all import TCP, UDP


def extract_ports(packet):
    """Extract source and destination ports from a TCP or UDP packet."""
    if TCP in packet or UDP in packet:
        return packet.sport, packet.dport
    return None, None


def run_sudo_command(command_parts, description="command"):
    """Run a command with sudo, logging the outcome.

    Args:
        command_parts: List of command arguments (without 'sudo' prefix).
        description: Human-readable label used in log messages.

    Returns:
        True if the command succeeded, False otherwise.
    """
    try:
        subprocess.run(["sudo"] + command_parts, check=True)
        logging.info(f"Applied {description}")
        return True
    except subprocess.CalledProcessError:
        logging.error(f"Failed to apply {description}")
        return False


def notify_and_log(level, title, message):
    """Log a message and display a Tkinter messagebox.

    Args:
        level: 'info', 'warning', or 'error'.
        title: Messagebox window title.
        message: Text shown in the log and messagebox.
    """
    if level == "info":
        logging.info(message)
        messagebox.showinfo(title, message)
    elif level == "warning":
        logging.warning(message)
        messagebox.showwarning(title, message)
    elif level == "error":
        logging.error(message)
        messagebox.showerror(title, message)
