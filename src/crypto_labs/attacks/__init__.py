"""
Cryptographic attacks module.

Implements attacks demonstrating cryptographic vulnerabilities:
- Two-time pad (OTP key reuse)
- Length extension attack on Hash(key||message)
- CBC padding oracle attack
- Timing side-channel attack
"""

from crypto_labs.attacks.length_extension import (
    ForgedMessage,
    LengthExtensionAttack,
)
from crypto_labs.attacks.length_extension import (
    demonstrate_attack as demonstrate_length_extension,
)
from crypto_labs.attacks.otp_reuse import (
    COMMON_CRIBS,
    CribResult,
    TwoTimePadAttack,
    apply_keystream,
    crib_drag,
    recover_keystream_bytes,
    xor_ciphertexts,
)
from crypto_labs.attacks.padding_oracle import (
    PaddingOracle,
    PaddingOracleAttack,
    PaddingOracleResult,
)
from crypto_labs.attacks.padding_oracle import (
    demonstrate_attack as demonstrate_padding_oracle,
)
from crypto_labs.attacks.timing_attack import (
    SecureMACVerifier,
    TimingAttack,
    TimingResult,
    VulnerableMACVerifier,
    secure_compare,
    vulnerable_compare,
)
from crypto_labs.attacks.timing_attack import (
    demonstrate_attack as demonstrate_timing_attack,
)

__all__ = [
    # OTP attacks
    "COMMON_CRIBS",
    "CribResult",
    "TwoTimePadAttack",
    "apply_keystream",
    "crib_drag",
    "recover_keystream_bytes",
    "xor_ciphertexts",
    # Length extension
    "ForgedMessage",
    "LengthExtensionAttack",
    "demonstrate_length_extension",
    # Padding oracle
    "PaddingOracle",
    "PaddingOracleAttack",
    "PaddingOracleResult",
    "demonstrate_padding_oracle",
    # Timing attack
    "TimingAttack",
    "TimingResult",
    "VulnerableMACVerifier",
    "SecureMACVerifier",
    "vulnerable_compare",
    "secure_compare",
    "demonstrate_timing_attack",
]
