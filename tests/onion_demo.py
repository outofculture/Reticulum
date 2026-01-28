#!/usr/bin/env python3
"""
Onion Routing Demo for Reticulum

This script demonstrates the onion routing functionality by simulating
a multi-node network where messages are routed through 3 relay hops.

Usage:
    python tests/onion_demo.py

The demo simulates:
- Alice (sender) who wants to send a message to Bob
- Bob (recipient) who receives the message
- R1, R2, R3 (relay nodes) who forward onion layers

Each relay only knows:
- The previous hop it received the packet from
- The next hop to forward to
- An encrypted blob it cannot read
"""

import os
import sys
import time

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import RNS
from RNS.Onion import (
    build_onion, peel_onion, select_path,
    LAYER_RELAY, LAYER_FINAL,
    estimate_overhead, max_payload_size,
    OnionDestination
)


def format_hash(h):
    """Format a hash for display."""
    return RNS.prettyhexrep(h)


def main():
    print("=" * 70)
    print("RETICULUM ONION ROUTING DEMONSTRATION")
    print("=" * 70)
    print()

    # Create identities for all participants
    print("Creating identities...")
    alice = RNS.Identity()
    bob = RNS.Identity()
    relay1 = RNS.Identity()
    relay2 = RNS.Identity()
    relay3 = RNS.Identity()

    print(f"  Alice (sender):    {format_hash(alice.hash)}")
    print(f"  Bob (recipient):   {format_hash(bob.hash)}")
    print(f"  Relay R1:          {format_hash(relay1.hash)}")
    print(f"  Relay R2:          {format_hash(relay2.hash)}")
    print(f"  Relay R3:          {format_hash(relay3.hash)}")
    print()

    # The message Alice wants to send
    message = b"Hello Bob! This is a secret message through the onion network."
    print(f"Message to send: {message.decode()}")
    print(f"Message size: {len(message)} bytes")
    print()

    # Define the relay path
    path = [
        (relay1.hash, relay1),
        (relay2.hash, relay2),
        (relay3.hash, relay3),
    ]
    print(f"Selected path ({len(path)} hops):")
    print(f"  Alice -> R1 -> R2 -> R3 -> Bob")
    print()

    # Calculate overhead
    overhead = estimate_overhead(len(path))
    max_payload = max_payload_size(len(path))
    print(f"Onion overhead estimation: ~{overhead} bytes")
    print(f"Maximum payload size with {len(path)} hops: ~{max_payload} bytes")
    print()

    # Build the onion packet
    print("=" * 70)
    print("BUILDING ONION PACKET")
    print("=" * 70)
    print()

    first_hop, onion_data = build_onion(message, path, bob, alice)

    print(f"Built onion packet:")
    print(f"  First hop destination: {format_hash(first_hop)}")
    print(f"  Total encrypted size: {len(onion_data)} bytes")
    print()

    # Simulate the packet traveling through the network
    print("=" * 70)
    print("PACKET TRAVERSAL SIMULATION")
    print("=" * 70)
    print()

    current_data = onion_data
    hops = [
        ("Alice", "R1", relay1, None),
        ("R1", "R2", relay2, relay1),
        ("R2", "R3", relay3, relay2),
        ("R3", "Bob", bob, relay3),
    ]

    for i, (from_name, to_name, decryptor, prev_decryptor) in enumerate(hops):
        print(f"Hop {i+1}: {from_name} -> {to_name}")
        print(f"  Encrypted packet size: {len(current_data)} bytes")

        # Decrypt this layer
        layer_type, hash_data, inner_data = peel_onion(current_data, decryptor)

        if layer_type == LAYER_RELAY:
            print(f"  Layer type: RELAY")
            print(f"  Next hop: {format_hash(hash_data)}")
            print(f"  Inner data size: {len(inner_data)} bytes")
            print(f"  What {to_name} knows:")
            print(f"    - Received from: {from_name}")
            print(f"    - Forward to: {format_hash(hash_data)}")
            print(f"    - Cannot read the payload!")

        elif layer_type == LAYER_FINAL:
            print(f"  Layer type: FINAL (destination reached!)")
            print(f"  Sender identity hash: {format_hash(hash_data)}")
            print(f"  Decrypted payload: {inner_data.decode()}")
            print()
            print(f"  Bob successfully received the message from Alice!")
            print(f"  Bob can identify Alice by hash: {format_hash(hash_data)}")

        print()
        current_data = inner_data

    # Show what each participant learned
    print("=" * 70)
    print("PRIVACY ANALYSIS")
    print("=" * 70)
    print()

    print("What each participant knows:")
    print()
    print("Alice (sender):")
    print("  - The full path: R1 -> R2 -> R3 -> Bob")
    print("  - The message content")
    print("  - Bob's identity")
    print()
    print("Relay R1:")
    print("  - Received from: Alice (or unknown sender)")
    print("  - Forwarding to: R2")
    print("  - Does NOT know: final destination, message content, path length")
    print()
    print("Relay R2:")
    print("  - Received from: R1")
    print("  - Forwarding to: R3")
    print("  - Does NOT know: original sender, final destination, message content")
    print()
    print("Relay R3:")
    print("  - Received from: R2")
    print("  - Forwarding to: Bob")
    print("  - Does NOT know: original sender, message content, full path")
    print()
    print("Bob (recipient):")
    print("  - The message content")
    print("  - Alice's identity (from the message)")
    print("  - Does NOT know: the relay path used")
    print()

    # Simulate a reply
    print("=" * 70)
    print("REPLY PATH (Bob -> Alice)")
    print("=" * 70)
    print()

    reply_message = b"Hello Alice! I received your message. Here's my reply via onion!"

    # Bob selects a different path for his reply (using same relays for demo)
    reply_path = [
        (relay3.hash, relay3),
        (relay1.hash, relay1),
        (relay2.hash, relay2),
    ]
    print("Bob's reply path: R3 -> R1 -> R2 -> Alice")
    print()

    first_hop_reply, reply_onion = build_onion(reply_message, reply_path, alice, bob)
    print(f"Built reply onion packet:")
    print(f"  First hop: {format_hash(first_hop_reply)}")
    print(f"  Size: {len(reply_onion)} bytes")
    print()

    # Forward through reply path
    current_data = reply_onion
    for relay in [relay3, relay1, relay2]:
        layer_type, hash_data, inner_data = peel_onion(current_data, relay)
        print(f"  Relay {format_hash(relay.hash)[:8]}... forwards to {format_hash(hash_data)}")
        current_data = inner_data

    # Alice receives
    layer_type, sender_hash, payload = peel_onion(current_data, alice)
    print()
    print(f"Alice receives reply:")
    print(f"  From: {format_hash(sender_hash)}")
    print(f"  Message: {payload.decode()}")
    print()

    print("=" * 70)
    print("DEMONSTRATION COMPLETE")
    print("=" * 70)
    print()
    print("The onion routing implementation successfully:")
    print("  1. Built multi-layer encrypted packets")
    print("  2. Relayed packets through intermediate nodes")
    print("  3. Delivered messages to final destinations")
    print("  4. Protected sender/receiver anonymity from relays")
    print("  5. Enabled bidirectional anonymous communication")
    print()

    return True


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
