import sys, secrets, hmac, getpass

def permute(bits, table):
    res = ""
    for position in table:
        res += bits[position-1]
    return res

def left_shift(bits, n):
    return bits[n:] + bits[:n]

def generate_keys(key):
    key = permute(key, PC1)
    left =key[:28]
    right =key[28:]
    keys = []

    for shift in shift_table:
        left = left_shift(left, shift)
        right = left_shift(right, shift)

        key_for_round = permute(left + right, PC2)
        keys.append(key_for_round)
    return keys

def xor(a,b):
    res = ""
    for i in range(len(a)):
        res += str(int(a[i])^int(b[i]))
    return res

def s_box_substitution(bits):
    res = ""
    for i in range(8):
        part = bits[i*6:(i+1)*6]
        row = int(part[0]+part[5],2)
        col = int(part[1:5], 2)
        value = S_boxes[i][row][col]
        res += format(value, "04b")
    return res

def f_func(right, key):
    expanded = permute(right, E)
    mixed = xor(expanded, key)
    substituted = s_box_substitution(mixed)
    result = permute(substituted, P)
    return result

def des_one_block(block, key, decrypt=False, trace=False):
    round_keys = generate_keys(key)
    if decrypt:
        round_keys = round_keys[::-1]
    block = permute(block, IP)

    left = block[:32]
    right = block[32:]

    for i, key in enumerate(round_keys):
        new_left = right
        new_right = xor(left, f_func(right, key))
        left = new_left
        right = new_right
        if trace:
            print(f"Round {i+1}:")
            print(f"K = {int(key,2):012X}")
            print(f"L = {int(left,2):08X}")
            print(f"R = {int(right,2):08X}")

    result = permute(right+left, FP)
    return result

def add_padding(data):
	padding = 8 - len(data) % 8
	return data + bytes([padding]*padding)

def remove_padding(data):
	if not data:
		raise ValueError("Data is empty")
	padding = data[-1]

	if (padding <1 or padding > 8) or (data[-padding:] != bytes([padding]*padding)):
		raise ValueError("Padding is invalid")

	return data[:-padding]

def bytes_to_bits(data):
	res=""
	for byte in data:
		res += format(int(byte), "08b")
	return res

def bits_to_bytes(bits):
	res=b""
	for i in range(0, len(bits), 8):
		byte = bits[i:i+8]
		res += bytes([int(byte,2)])
	return res

def cbc_encrypt(data, key):
	data = add_padding(data)

	IV = secrets.token_bytes(8)
	previous = bytes_to_bits(IV)
	result = IV

	for i in range(0, len(data), 8):
		block = data[i:i+8]
		block_bits = bytes_to_bits(block)

		mixed = xor(previous, block_bits)
		encrypted = des_one_block(mixed, key)

		result += bits_to_bytes(encrypted)
		previous = encrypted
	return result

def cbc_decrypt(data, key):
	if len(data) % 8 != 0 or len(data) < 16:
		raise ValueError("Data is invalid")
	previous = bytes_to_bits(data[:8])
	result=b""
	for i in range(8, len(data), 8):
		block = data[i:i+8]
		block_bits = bytes_to_bits(block)

		decrypted = des_one_block(block_bits, key, True)
		original = xor(decrypted, previous)
		result += bits_to_bytes(original)
		previous = block_bits
	return remove_padding(result)

def cbc_mac (data, key):
	data = add_padding(data)
	previous = "0" *64
	for i in range(0, len(data), 8):
		block = data[i:i+8]
		block_bits = bytes_to_bits(block)
		mixed = xor(previous, block_bits)
		previous = des_one_block(mixed, key)
	return bits_to_bytes(previous)

def verify_mac (data, key, tag):
	calculated = cbc_mac(data, key)
	return hmac.compare_digest(calculated, tag)

def encrypt_then_mac(data, key_enc, key_mac):
	encrypted = cbc_encrypt(data, key_enc)
	tag = cbc_mac(encrypted, key_mac)
	return encrypted, tag

def verify_then_decrypt(encrypted, key_enc, key_mac, tag):
	if not verify_mac(encrypted, key_mac, tag):
		raise ValueError("MAC verification failed")
	return cbc_decrypt(encrypted, key_enc)

def create_authenticated_file(data, key_enc, key_mac):
	encrypted, tag = encrypt_then_mac(data, key_enc, key_mac)
	return encrypted + tag

def read_authenticated_file(data, key_enc, key_mac):
	if len(data) % 8 != 0 or len(data) < 24:
		raise ValueError("Data is invalid")
	encrypted = data[:-8]
	tag = data[-8:]
	return verify_then_decrypt(encrypted, key_enc, key_mac, tag)

def check_key(key_hex):
	if len(key_hex) != 16:
		raise ValueError("Key must contain 16 hex characters")
	key_bytes = bytes.fromhex(key_hex)
	for byte in key_bytes:
		if byte.bit_count() %2 != 1:
			raise ValueError("Key must be odd number")
	if key_hex.upper() in WEAK_KEYS:
			raise ValueError("Key is weak")
	return bytes_to_bits(key_bytes)

IP = [58,50,42,34,26,18,10,2,
      60,52,44,36,28,20,12,4,
      62,54,46,38,30,22,14,6,
      64,56,48,40,32,24,16,8,
      57,49,41,33,25,17,9,1,
      59,51,43,35,27,19,11,3,
      61,53,45,37,29,21,13,5,
      63,55,47,39,31,23,15,7]

FP = [40, 8, 48, 16, 56, 24, 64, 32,
	    39, 7, 47, 15, 55, 23, 63, 31,
		38, 6, 46, 14, 54, 22, 62, 30,
		37, 5, 45, 13, 53, 21, 61, 29,
		36, 4, 44, 12, 52, 20, 60, 28,
		35, 3, 43, 11, 51, 19, 59, 27,
		34, 2, 42, 10, 50, 18, 58, 26,
		33, 1, 41, 9, 49, 17, 57, 25]

PC1 = [57, 49, 41, 33, 25, 17, 9,
		1, 58, 50, 42, 34, 26, 18,
		10, 2, 59, 51, 43, 35, 27,
		19, 11, 3, 60, 52, 44, 36,
		63, 55, 47, 39, 31, 23, 15,
		7, 62, 54, 46, 38, 30, 22,
		14, 6, 61, 53, 45, 37, 29,
		21, 13, 5, 28, 20, 12, 4]

PC2 = [14, 17, 11, 24, 1, 5,
			3, 28, 15, 6, 21, 10,
			23, 19, 12, 4, 26, 8,
			16, 7, 27, 20, 13, 2,
			41, 52, 31, 37, 47, 55,
			30, 40, 51, 45, 33, 48,
			44, 49, 39, 56, 34, 53,
			46, 42, 50, 36, 29, 32]

shift_table = [1, 1, 2, 2,
			2, 2, 2, 2,
			1, 2, 2, 2,
			2, 2, 2, 1]

E = [32, 1, 2, 3, 4, 5, 4, 5,
		6, 7, 8, 9, 8, 9, 10, 11,
		12, 13, 12, 13, 14, 15, 16, 17,
		16, 17, 18, 19, 20, 21, 20, 21,
		22, 23, 24, 25, 24, 25, 26, 27,
		28, 29, 28, 29, 30, 31, 32, 1]


P = [16, 7, 20, 21,
	29, 12, 28, 17,
	1, 15, 23, 26,
	5, 18, 31, 10,
	2, 8, 24, 14,
	32, 27, 3, 9,
	19, 13, 30, 6,
	22, 11, 4, 25]

S_boxes = [[[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
		[0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
		[4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
		[15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],

		[[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
		[3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
		[0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
		[13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],

		[[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
		[13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
		[13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
		[1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],

		[[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
		[13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
		[10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
		[3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],

		[[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
		[14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
		[4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
		[11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],

		[[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
		[10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
		[9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
		[4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],

		[[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
		[13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
		[1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
		[6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],

		[[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
		[1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
		[7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
		[2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]]]

WEAK_KEYS={
	"0101010101010101",
    "FEFEFEFEFEFEFEFE",
    "E0E0E0E0F1F1F1F1",
    "1F1F1F1F0E0E0E0E",

    "01FE01FE01FE01FE",
    "FE01FE01FE01FE01",
    "1FE01FE00EF10EF1",
    "E01FE01FF10EF10E",
    "01E001E001F101F1",
    "E001E001F101F101",
    "1FFE1FFE0EFE0EFE",
    "FE1FFE1FFE0EFE0E",
    "011F011F010E010E",
    "1F011F010E010E01",
    "E0FEE0FEF1FEF1FE",
    "FEE0FEE0FEF1FEF1"

}

def main():
	if len(sys.argv) <2 :
		print("Вкажіть режим: enc, dec, mac чи verify")
		sys.exit(1)

	mode = sys.argv[1]
	if mode == "interactive":
		selected_mode = input("Режим (enc,dec,mac,verify): ").strip().lower()
		if selected_mode not in ("enc", "dec", "mac", "verify"):
			print("Invalid mode")
			sys.exit(1)
		key_hex = getpass.getpass("DES key: ").strip()
		input_file = input("input file: ").strip()
		arguments = [sys.argv[0], selected_mode, key_hex, input_file]
		if selected_mode in ("enc", "dec"):
			arguments.append(input("Output file: ").strip())
		elif selected_mode == "verify":
			arguments.append(input("MAC tag: ").strip())
		sys.argv = arguments
		mode = selected_mode
	if mode == "enc":
		if len(sys.argv) !=5:
			raise ValueError ("Usage: enc KEYHEX input output")
		key= check_key(sys.argv[2])
		with open(sys.argv[3],"rb") as f:
			data = f.read()

		encrypted = cbc_encrypt(data, key)
		with open(sys.argv[4],"wb") as f:
			f.write(encrypted)
		print("Режим шифрування")

	elif mode == "dec":
		if len(sys.argv) !=5:
			raise ValueError ("Usage: dec KEYHEX input output")

		key= check_key(sys.argv[2])
		with open(sys.argv[3],"rb") as f:
			data = f.read()

		decrypted = cbc_decrypt(data, key)
		with open(sys.argv[4],"wb") as f:
			f.write(decrypted)
		print("Режим розшифрування")

	elif mode == "mac":
		if len(sys.argv) !=4:
			raise ValueError ("Usage: mac KEYHEX input")
		key= check_key(sys.argv[2])

		with open(sys.argv[3],"rb") as f:
			data = f.read()
		tag = cbc_mac(data, key)
		print(tag.hex().upper())

	elif mode == "verify":
		if len(sys.argv) !=5:
			raise ValueError ("Usage: verify KEYHEX input TAGHEX")
		key= check_key(sys.argv[2])
		with open(sys.argv[3],"rb") as f:
			data = f.read()
		if len(sys.argv[4]) !=16:
			raise ValueError ("Invalid MAC length")
		tag = bytes.fromhex(sys.argv[4])
		if verify_mac(data, key, tag):
			print("OK")
			sys.exit(0)
		else:
			print("FAIL")
			sys.exit(1)

	else:
		print("Незрозумілий режим")
		sys.exit(1)

if __name__ == '__main__':
	main()





