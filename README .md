# Irregular Block Transposition Cipher

Educational Python project for the course *Computers and Information Security*.

## Important scope note
The assignment sheet names **Irregular Block Transposition** but does not provide a formal algorithm specification. This project therefore uses an explicit, reproducible classroom variant:
- a positional permutation key: `[3, 1, 4, 0, 2]` (zero-based positions);
- a repeating irregular block-size pattern: `[3, 5, 2, 4]`;
- for a shorter block, filter the full permutation to positions that exist in that block;
- do not add padding; preserve every character, including spaces and punctuation.

Please confirm this exact variant and key format with your TA before submission. If the TA supplied a different rule, the implementation and report must be adjusted.

## Requirements
- Python 3; standard library only.
- No pip packages or ready-made cipher libraries.
- Core encryption and decryption logic implemented in this source file.

## Run
```bash
python irregular_block_transposition.py
```

## Run tests
Run the program and choose option 3.

## Default key
- Permutation: `[3, 1, 4, 0, 2]`
- Block pattern: `[3, 5, 2, 4]`

The block pattern repeats until the whole message is processed. The final block may be shorter.
