import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main
key = main.check_key("133457799BBCDFF1")
plaintext = b"AAAAAAAABBBBBBBBCCCCCCCC"

encrypted = main.cbc_encrypt(plaintext, key)
damaged = bytearray(encrypted)
damaged[8] ^=1

original = main.cbc_decrypt(encrypted, key)
modified = main.cbc_decrypt(bytes(damaged), key)
print("Original: ",original)
print("Modified: ",modified)

for i in range(0,len(original), 8):
    block1 = original[i:i+8]
    block2 = modified[i:i+8]
    changed = sum(a != b for a, b in zip(block1, block2))
    print(f"Block {i//8 +1}: {changed} changed bytes")