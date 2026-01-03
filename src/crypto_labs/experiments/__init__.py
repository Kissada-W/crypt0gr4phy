"""
Experiments — Security games and cryptographic experiments.

This module provides frameworks for formal security experiments
as taught in Cryptography I, including:

- IND-CPA (Indistinguishability under Chosen Plaintext Attack)
- Perfect secrecy verification
- Semantic security testing

Example usage:
    >>> from crypto_labs.experiments import analyze_scheme, test_perfect_secrecy
    >>> result = test_perfect_secrecy("OTP", otp_encrypt, key_gen)
    >>> print(result)
"""

from crypto_labs.experiments.indistinguishability import (
    Distinguisher,
    PerfectSecrecyResult,
    SemanticSecurityResult,
    check_perfect_secrecy,
    check_semantic_security,
    demonstrate_ecb_insecurity,
    demonstrate_otp_perfect_secrecy,
)
from crypto_labs.experiments.security_games import (
    ChallengerBit,
    DeterministicExploitAdversary,
    ExperimentResult,
    INDCPAAdversary,
    INDCPAChallenger,
    RandomGuessingAdversary,
    SecurityAnalysis,
    analyze_scheme,
    run_ind_cpa_experiment,
)

__all__ = [
    # Security games
    "INDCPAChallenger",
    "INDCPAAdversary",
    "RandomGuessingAdversary",
    "DeterministicExploitAdversary",
    "ChallengerBit",
    "ExperimentResult",
    "SecurityAnalysis",
    "run_ind_cpa_experiment",
    "analyze_scheme",
    # Indistinguishability
    "Distinguisher",
    "PerfectSecrecyResult",
    "SemanticSecurityResult",
    "check_perfect_secrecy",
    "check_semantic_security",
    "demonstrate_otp_perfect_secrecy",
    "demonstrate_ecb_insecurity",
]
