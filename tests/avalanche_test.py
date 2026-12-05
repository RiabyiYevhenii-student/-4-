import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import main
key = main.check_key("133457799BBCDFF1")
plaintext = format(0x0123456789ABCDEF, "064b")
original = main.des_one_block(plaintext, key)
print("Original:", format(int(original,2), "016X"))

modified_plaintext = "1" + plaintext[1:]
if plaintext[0] == "1":
	modified_plaintext = "0" + plaintext[1:]
modified = main.des_one_block(modified_plaintext, key)
changed_bits = sum(a != b for a, b in zip(original, modified))
print("Modified:", format(int(modified,2), "016X"))
print("Changed bits:", changed_bits, "/ 64")

plaintext_results = []

for i in range(64):
    flipped = list(plaintext)
    flipped[i] = "1" if flipped[i] == "0" else "0"
    flipped = "".join(flipped)

    encrypted = main.des_one_block(flipped, key)
    changed = sum(a != b for a, b in zip(original, encrypted))
    plaintext_results.append(changed)
print("Plaintext tests:", len(plaintext_results))
print("Minimum", min(plaintext_results))
print("Maximum", max(plaintext_results))
print("Average", sum(plaintext_results) / len(plaintext_results))

key_results = []
for i in range(64):
    if i%8 ==7:
        continue
    flipped_key = list(key)
    flipped_key[i] = "1" if flipped_key[i] == "0" else "0"
    flipped_key = "".join(flipped_key)

    encrypted = main.des_one_block(plaintext, flipped_key)
    changed = sum(a != b for a, b in zip(original, encrypted))
    key_results.append(changed)
print("Key tests:", len(key_results))
print("Key minimum", min(key_results))
print("Key maximum", max(key_results))
print("Key average", sum(key_results) / len(key_results))

import matplotlib.pyplot as plt

results_dir = Path(__file__).resolve().parent.parent / "results"
results_dir.mkdir(exist_ok=True)

plt.figure(figsize=(15,10))
plt.hist(plaintext_results, bins=range(0,66), edgecolor="black")
plt.title("DES Avalanche Effect - Plaintext Bits")
plt.xlabel("Bits")
plt.ylabel("Frequency")
plt.xlim(0,64)
plt.grid(axis="y", alpha=0.3)
plt.tight_layout()
plt.savefig(results_dir / "avalanche_plaintext.png", dpi=150)
plt.close()

plt.figure(figsize=(15,10))
plt.hist(key_results, bins=range(0,66), edgecolor="black")
plt.title("DES Avalanche Effect - Key Bits")
plt.xlabel("Bits")
plt.ylabel("Frequency")
plt.xlim(0,64)
plt.grid(axis="y", alpha=0.3)
plt.tight_layout()
plt.savefig(results_dir / "avalanche_key.png", dpi=150)
plt.close()