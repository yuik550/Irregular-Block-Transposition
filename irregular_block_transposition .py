"""
Irregular Block Transposition Cipher
Educational implementation for the Computers and Information Security project.

Key format:
    permutation = [3, 1, 4, 0, 2]  (zero-based positions)
    block_pattern = [3, 5, 2, 4]   (irregular block lengths, repeated cyclically)

For a block of length L, retain from the full permutation only the values < L.
This produces a valid permutation of positions 0..L-1.
No padding is added. Spaces, punctuation, digits, and Unicode characters are
treated as ordinary characters and are preserved.
"""

from typing import List, Sequence, Tuple


DEFAULT_PERMUTATION = [3, 1, 4, 0, 2]
DEFAULT_BLOCK_PATTERN = [3, 5, 2, 4]


def validate_key(permutation: Sequence[int], block_pattern: Sequence[int]) -> None:
    """Validate the permutation and irregular block-size pattern."""
    if not isinstance(permutation, (list, tuple)) or not permutation:
        raise ValueError("Permutation key must be a non-empty list of integers.")

    n = len(permutation)
    if any(type(x) is not int for x in permutation):
        raise ValueError("Every permutation value must be an integer.")
    if sorted(permutation) != list(range(n)):
        raise ValueError(
            f"Permutation must contain every integer from 0 to {n - 1} exactly once."
        )

    if not isinstance(block_pattern, (list, tuple)) or not block_pattern:
        raise ValueError("Block pattern must be a non-empty list of positive integers.")
    if any(type(size) is not int for size in block_pattern):
        raise ValueError("Every block size must be an integer.")
    if any(size < 1 or size > n for size in block_pattern):
        raise ValueError(f"Every block size must be between 1 and {n}.")


def make_blocks(text: str, block_pattern: Sequence[int]) -> List[str]:
    """Split text into consecutive blocks using a repeating irregular pattern."""
    blocks = []
    position = 0
    pattern_index = 0

    while position < len(text):
        block_size = block_pattern[pattern_index % len(block_pattern)]
        blocks.append(text[position:position + block_size])
        position += block_size
        pattern_index += 1

    return blocks


def effective_order(block_length: int, permutation: Sequence[int]) -> List[int]:
    """
    Get a valid order for a shorter block by filtering the full permutation.
    Example: permutation [3,1,4,0,2], length 3 -> [1,0,2].
    """
    return [position for position in permutation if position < block_length]


def encrypt(plaintext: str,
            permutation: Sequence[int] = DEFAULT_PERMUTATION,
            block_pattern: Sequence[int] = DEFAULT_BLOCK_PATTERN) -> str:
    """Encrypt by reordering characters independently inside irregular blocks."""
    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string.")
    validate_key(permutation, block_pattern)

    ciphertext_parts = []
    for block in make_blocks(plaintext, block_pattern):
        order = effective_order(len(block), permutation)
        ciphertext_parts.append("".join(block[index] for index in order))

    return "".join(ciphertext_parts)


def decrypt(ciphertext: str,
            permutation: Sequence[int] = DEFAULT_PERMUTATION,
            block_pattern: Sequence[int] = DEFAULT_BLOCK_PATTERN) -> str:
    """Decrypt by applying the inverse position mapping to each irregular block."""
    if not isinstance(ciphertext, str):
        raise TypeError("Ciphertext must be a string.")
    validate_key(permutation, block_pattern)

    plaintext_parts = []
    position = 0
    pattern_index = 0

    while position < len(ciphertext):
        block_size = block_pattern[pattern_index % len(block_pattern)]
        actual_length = min(block_size, len(ciphertext) - position)
        encrypted_block = ciphertext[position:position + actual_length]

        order = effective_order(actual_length, permutation)
        recovered = [""] * actual_length
        for output_index, original_index in enumerate(order):
            recovered[original_index] = encrypted_block[output_index]

        plaintext_parts.append("".join(recovered))
        position += actual_length
        pattern_index += 1

    return "".join(plaintext_parts)


def run_tests() -> List[Tuple[str, bool, str]]:
    """Run required normal, whitespace, special-character, Unicode and invalid-key tests."""
    cases = [
        ("Normal text", "HELLO WORLD"),
        ("Spaces", "MEET ME AT 5 PM"),
        ("Special characters", "Hi, team! #2026."),
        ("Short text / incomplete final block", "ABC"),
        ("Unicode characters", "مرحبا Python 😊"),
    ]

    results = []
    for name, message in cases:
        encrypted = encrypt(message)
        recovered = decrypt(encrypted)
        results.append((name, recovered == message, encrypted))

    try:
        encrypt("TEST", [0, 0, 2], [2])
        results.append(("Invalid permutation rejected", False, "No error raised"))
    except ValueError:
        results.append(("Invalid permutation rejected", True, "ValueError raised"))

    try:
        encrypt("TEST", DEFAULT_PERMUTATION, [0, 2])
        results.append(("Invalid block size rejected", False, "No error raised"))
    except ValueError:
        results.append(("Invalid block size rejected", True, "ValueError raised"))

    return results


def read_numbers(prompt: str, default: Sequence[int]) -> List[int]:
    """Read comma-separated integers; an empty answer keeps the default."""
    answer = input(prompt).strip()
    if not answer:
        return list(default)
    try:
        return [int(part) for part in answer.split(",")]
    except ValueError:
        raise ValueError("Keys must be whole numbers separated by commas.") from None


def main() -> None:
    print("IRREGULAR BLOCK TRANSPOSITION CIPHER")
    print("-----------------------------------")
    print("1) Encrypt")
    print("2) Decrypt")
    print("3) Run tests")
    choice = input("Choose 1, 2 or 3: ").strip()

    if choice == "3":
        for name, passed, detail in run_tests():
            print(("PASS" if passed else "FAIL"), "-", name, "->", repr(detail))
        return
    if choice not in ("1", "2"):
        print("Invalid choice. Please enter 1, 2 or 3.")
        return

    message = input("Enter the message: ")

    try:
        if not message or not message.isprintable():
            raise ValueError("Message is empty or has unsupported characters.")
        permutation = read_numbers(
            "Permutation (Enter = 3,1,4,0,2): ", DEFAULT_PERMUTATION)
        pattern = read_numbers(
            "Block pattern (Enter = 3,5,2,4): ", DEFAULT_BLOCK_PATTERN)
        action = encrypt if choice == "1" else decrypt
        result = action(message, permutation, pattern)
        print("Input :", message)
        print("Output:", result)
        if choice == "1":
            print("Recovered:", decrypt(result, permutation, pattern))
    except (TypeError, ValueError) as error:
        print("Input error:", error)


if __name__ == "__main__":
    main()
