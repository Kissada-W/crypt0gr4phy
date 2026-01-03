"""
Security games and cryptographic experiments.

This module implements formal security experiments as taught in Cryptography I,
providing frameworks for:
- IND-CPA (Indistinguishability under Chosen Plaintext Attack)
- Perfect secrecy verification
- Semantic security testing

These experiments translate formal cryptographic definitions into executable code,
demonstrating both secure and insecure constructions.
"""

from __future__ import annotations

import secrets
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Callable, Protocol

if TYPE_CHECKING:
    pass


class EncryptionOracle(Protocol):
    """Protocol for encryption oracles in security games."""

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt plaintext and return ciphertext."""
        ...


class ChallengerBit(Enum):
    """The secret bit chosen by the challenger."""

    ZERO = 0
    ONE = 1


@dataclass(frozen=True)
class ExperimentResult:
    """Result of a security experiment.

    Attributes:
        adversary_guess: The bit guessed by the adversary.
        challenger_bit: The actual secret bit.
        won: Whether the adversary won.
        queries: Number of oracle queries made.
    """

    adversary_guess: ChallengerBit
    challenger_bit: ChallengerBit
    won: bool
    queries: int


class INDCPAChallenger:
    """
    Challenger for IND-CPA security game.

    The IND-CPA game works as follows:
    1. Challenger generates a secret key and random bit b
    2. Adversary submits two equal-length messages (m0, m1)
    3. Challenger encrypts mb and returns the ciphertext
    4. Adversary guesses b

    The adversary wins if their guess equals b.
    A scheme is IND-CPA secure if no efficient adversary can
    win with probability significantly greater than 1/2.
    """

    def __init__(
        self,
        encrypt_fn: Callable[[bytes, bytes], bytes],
        key_generator: Callable[[], bytes],
    ) -> None:
        """
        Initialize the challenger.

        Args:
            encrypt_fn: Encryption function (plaintext, key) -> ciphertext.
            key_generator: Function to generate random keys.
        """
        self._encrypt_fn = encrypt_fn
        self._key = key_generator()
        self._secret_bit = ChallengerBit(secrets.randbelow(2))
        self._query_count = 0
        self._challenge_issued = False

    @property
    def query_count(self) -> int:
        """Return number of encryption queries made."""
        return self._query_count

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encryption oracle for the adversary.

        The adversary can call this to encrypt arbitrary messages.

        Args:
            plaintext: Message to encrypt.

        Returns:
            Encrypted ciphertext.
        """
        self._query_count += 1
        return self._encrypt_fn(plaintext, self._key)

    def challenge(self, m0: bytes, m1: bytes) -> bytes:
        """
        Issue the IND-CPA challenge.

        Args:
            m0: First message (used if secret bit is 0).
            m1: Second message (used if secret bit is 1).

        Returns:
            Encryption of m0 or m1 based on secret bit.

        Raises:
            ValueError: If messages have different lengths or challenge already issued.
        """
        if self._challenge_issued:
            raise ValueError("Challenge can only be issued once")

        if len(m0) != len(m1):
            raise ValueError(f"Messages must have equal length: {len(m0)} != {len(m1)}")

        self._challenge_issued = True

        if self._secret_bit == ChallengerBit.ZERO:
            return self.encrypt(m0)
        else:
            return self.encrypt(m1)

    def verify(self, guess: ChallengerBit) -> ExperimentResult:
        """
        Verify the adversary's guess.

        Args:
            guess: The adversary's guess for the secret bit.

        Returns:
            ExperimentResult with outcome.

        Raises:
            ValueError: If challenge was not issued.
        """
        if not self._challenge_issued:
            raise ValueError("Must issue challenge before verifying")

        return ExperimentResult(
            adversary_guess=guess,
            challenger_bit=self._secret_bit,
            won=(guess == self._secret_bit),
            queries=self._query_count,
        )


class INDCPAAdversary(ABC):
    """
    Base class for IND-CPA adversaries.

    Subclass this to implement specific attack strategies.
    """

    @abstractmethod
    def attack(self, challenger: INDCPAChallenger) -> ChallengerBit:
        """
        Execute the attack against the challenger.

        Args:
            challenger: The IND-CPA challenger.

        Returns:
            Guess for the secret bit.
        """
        pass


class RandomGuessingAdversary(INDCPAAdversary):
    """
    Adversary that guesses randomly.

    This achieves exactly 50% success rate, representing
    the baseline for any IND-CPA game.
    """

    def attack(self, challenger: INDCPAChallenger) -> ChallengerBit:
        """Make a random guess."""
        # Must issue a challenge first (required by game rules)
        _challenge_ct = challenger.challenge(b"message0", b"message1")
        return ChallengerBit(secrets.randbelow(2))


class DeterministicExploitAdversary(INDCPAAdversary):
    """
    Adversary that exploits deterministic encryption.

    If the encryption scheme is deterministic (like textbook RSA
    or ECB mode), this adversary wins with probability 1 by
    encrypting m0 separately and comparing with the challenge.
    """

    def attack(self, challenger: INDCPAChallenger) -> ChallengerBit:
        """
        Exploit deterministic encryption to win with probability 1.
        """
        m0 = b"AAAAAAAAAAAAAAAA"  # 16 bytes for AES block
        m1 = b"BBBBBBBBBBBBBBBB"

        # Get challenge ciphertext
        challenge_ct = challenger.challenge(m0, m1)

        # Encrypt m0 directly and compare
        # If encryption is deterministic, this reveals the bit
        m0_ct = challenger.encrypt(m0)

        if challenge_ct == m0_ct:
            return ChallengerBit.ZERO
        else:
            return ChallengerBit.ONE


def run_ind_cpa_experiment(
    adversary: INDCPAAdversary,
    encrypt_fn: Callable[[bytes, bytes], bytes],
    key_generator: Callable[[], bytes],
    trials: int = 100,
) -> float:
    """
    Run IND-CPA experiment multiple times and compute advantage.

    The advantage is defined as:
        Adv = |Pr[adversary wins] - 1/2|

    A scheme is IND-CPA secure if advantage is negligible.

    Args:
        adversary: The adversary to test.
        encrypt_fn: Encryption function (plaintext, key) -> ciphertext.
        key_generator: Function to generate random keys.
        trials: Number of experiment runs.

    Returns:
        Advantage of the adversary (0.0 to 0.5).
    """
    wins = 0

    for _ in range(trials):
        challenger = INDCPAChallenger(encrypt_fn, key_generator)
        guess = adversary.attack(challenger)
        result = challenger.verify(guess)
        if result.won:
            wins += 1

    win_rate = wins / trials
    advantage = abs(win_rate - 0.5)

    return advantage


@dataclass
class SecurityAnalysis:
    """
    Security analysis result.

    Attributes:
        scheme_name: Name of the encryption scheme.
        adversary_name: Name of the adversary used.
        trials: Number of trials run.
        wins: Number of adversary wins.
        win_rate: Proportion of wins.
        advantage: IND-CPA advantage.
        is_secure: Whether advantage is negligible (< 0.1).
    """

    scheme_name: str
    adversary_name: str
    trials: int
    wins: int
    win_rate: float
    advantage: float
    is_secure: bool

    def __str__(self) -> str:
        status = "✓ SECURE" if self.is_secure else "✗ INSECURE"
        return (
            f"Security Analysis: {self.scheme_name}\n"
            f"  Adversary: {self.adversary_name}\n"
            f"  Trials: {self.trials}\n"
            f"  Win rate: {self.win_rate:.2%}\n"
            f"  Advantage: {self.advantage:.4f}\n"
            f"  Status: {status}"
        )


def analyze_scheme(
    scheme_name: str,
    encrypt_fn: Callable[[bytes, bytes], bytes],
    key_generator: Callable[[], bytes],
    adversary: INDCPAAdversary | None = None,
    trials: int = 100,
) -> SecurityAnalysis:
    """
    Analyze a scheme's IND-CPA security.

    Args:
        scheme_name: Name for reporting.
        encrypt_fn: Encryption function.
        key_generator: Key generation function.
        adversary: Adversary to use (default: DeterministicExploitAdversary).
        trials: Number of trials.

    Returns:
        SecurityAnalysis with results.
    """
    if adversary is None:
        adversary = DeterministicExploitAdversary()

    wins = 0
    for _ in range(trials):
        challenger = INDCPAChallenger(encrypt_fn, key_generator)
        guess = adversary.attack(challenger)
        result = challenger.verify(guess)
        if result.won:
            wins += 1

    win_rate = wins / trials
    advantage = abs(win_rate - 0.5)

    return SecurityAnalysis(
        scheme_name=scheme_name,
        adversary_name=adversary.__class__.__name__,
        trials=trials,
        wins=wins,
        win_rate=win_rate,
        advantage=advantage,
        is_secure=(advantage < 0.1),  # Threshold for "negligible"
    )
