# Contributing Guide

Thank you for your interest in contributing to the Cryptography I Toolkit!

---

## Development Setup

```bash
# Clone the repository
git clone https://github.com/Kissada-W/01-cryptography.git
cd 01-cryptography

# Create virtual environment and install dependencies
uv venv
uv sync

# Run tests to verify setup
uv run pytest
```

---

## Code Standards

### Type Hints

All functions must have complete type annotations:

```python
def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt plaintext with key."""
    ...
```

### Docstrings

Use Google-style docstrings:

```python
def my_function(param1: str, param2: int) -> bool:
    """
    Brief description of function.

    Args:
        param1: Description of param1.
        param2: Description of param2.

    Returns:
        Description of return value.

    Raises:
        ValueError: When something is invalid.
    """
```

### Formatting

- Code is formatted with `ruff` or `black`
- Maximum line length: 88 characters
- Use explicit imports (no `from module import *`)

---

## Testing Requirements

### Write Tests

All new code must include tests:

```python
# tests/test_new_feature.py
class TestNewFeature:
    def test_basic_functionality(self) -> None:
        """Feature works in normal case."""
        ...

    def test_edge_case(self) -> None:
        """Feature handles edge case correctly."""
        ...
```

### Run Tests

```bash
# Run all tests
uv run pytest

# Run with verbose output
uv run pytest -v

# Run specific test file
uv run pytest src/crypto_labs/tests/test_symmetric.py
```

---

## Pull Request Process

1. **Create a branch**: `git checkout -b feature/my-feature`
2. **Make changes**: Follow code standards above
3. **Write tests**: Ensure coverage for new code
4. **Run tests**: `uv run pytest`
5. **Commit**: Use clear commit messages
6. **Open PR**: Describe changes and link relevant issues

---

## Security Considerations

When adding cryptographic code:

1. **Document limitations**: This is educational code
2. **No constant-time claims**: Unless actually implemented
3. **Show vulnerabilities**: Attack demos are valuable
4. **Reference theory**: Link to course concepts

---

## Questions?

Open an issue for discussion before major changes.
