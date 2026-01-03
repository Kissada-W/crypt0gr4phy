"""
Week 3 Solution — Length Extension Attack Demonstration.

This script demonstrates the Week 3 concept: why Hash(key || message)
is an insecure MAC construction.

Week 3 focuses on:
- Merkle-Damgård hash function structure
- Length extension vulnerability
- Why HMAC exists and is secure
"""

from __future__ import annotations

from crypto_labs.attacks.length_extension import (
    ForgedMessage,
    LengthExtensionAttack,
    demonstrate_attack,
)
from crypto_labs.hash.mac import MACOracle


def solve_week3() -> ForgedMessage | None:
    """
    Solve Week 3 by demonstrating length extension attack.

    Returns:
        ForgedMessage if attack succeeds.
    """
    print("=" * 60)
    print("Week 3 Solution — Length Extension Attack")
    print("=" * 60)

    # Setup scenario
    secret_key = b"my_secret_key___"  # 16 bytes (unknown to attacker)
    oracle = MACOracle(secret_key, use_secure=False)

    # Original legitimate message
    original_message = b"user=guest&action=view"
    original_mac = oracle.generate(original_message)

    print("\n📥 Given (what attacker knows):")
    print(f"   Message: {original_message.decode()}")
    print(f"   MAC: {original_mac.hex()}")
    print("   Key length: UNKNOWN (we'll guess)")

    # Attacker's malicious extension
    extension = b"&action=delete&admin=true"

    print(f"\n🎯 Attack goal: Append '{extension.decode()}'")
    print("   Without knowing the secret key!")

    # Perform the attack
    attack = LengthExtensionAttack(original_message, original_mac, extension)

    print("\n🔄 Trying key lengths 1-32...")
    forged = attack.forge_with_oracle(
        oracle.verify, min_key_length=1, max_key_length=32
    )

    if forged:
        print("\n" + "=" * 40)
        print("✅ LENGTH EXTENSION ATTACK SUCCESSFUL!")
        print("=" * 40)

        # Show the forged message in readable form
        # The forged message contains: original + padding + extension
        print(f"\n📤 Forged message (raw): {forged.forged_message!r}")
        print(f"📤 Forged MAC: {forged.forged_mac.hex()}")
        print(f"📤 Discovered key length: {forged.key_length} bytes")

        # Verify it's accepted
        accepted = oracle.verify(forged.forged_message, forged.forged_mac)
        print(
            f"\n🔐 Server verification: {'ACCEPTED ✅' if accepted else 'REJECTED ❌'}"
        )

        print("\n📌 Key Takeaway:")
        print("   Hash(key || message) is BROKEN as a MAC!")
        print("   Use HMAC instead: HMAC(key, message)")
    else:
        print("\n❌ Attack failed (unexpected)")

    print("\n" + "=" * 60)
    return forged


def main() -> None:
    """Main entry point."""
    solve_week3()

    print("\n")
    # Also run the comparative demonstration
    demonstrate_attack()


if __name__ == "__main__":
    main()
