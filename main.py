#!/usr/bin/env python3
import sys
import json
import getpass
from pathlib import Path
from cryptography.fernet import Fernet

AUTHOR = 't.me/Bengamin_Button t.me/XillenAdapter'
VAULT_FILE = Path('vault.enc')
KEY_FILE = Path('vault.key')


def usage():
	print(AUTHOR)
	print('usage: python main.py init | add <site> <login> | get <site> | list | export <file.json> | import <file.json>')


def derive_key(master: str) -> bytes:
	# Simple derivation for demo purposes; for production use PBKDF2/argon2
	from hashlib import sha256
	return sha256(('xillen:' + master).encode()).digest()


def load_cipher(master: str) -> Fernet:
	if not KEY_FILE.exists():
		KEY_FILE.write_bytes(Fernet.generate_key())
	key_material = KEY_FILE.read_bytes()
	# mix with master-derived
	mixed = bytes(a ^ b for a, b in zip(key_material[:32], derive_key(master)))
	return Fernet(Fernet.generate_key() if len(mixed) != 32 else base64_urlsafe_key(mixed))


def base64_urlsafe_key(raw32: bytes) -> bytes:
	import base64
	return base64.urlsafe_b64encode(raw32)


def load_vault(cipher: Fernet) -> dict:
	if not VAULT_FILE.exists():
		return {}
	data = cipher.decrypt(VAULT_FILE.read_bytes())
	return json.loads(data.decode('utf-8'))


def save_vault(cipher: Fernet, vault: dict):
	VAULT_FILE.write_bytes(cipher.encrypt(json.dumps(vault, ensure_ascii=False, indent=2).encode('utf-8')))


def cmd_init():
	master = getpass.getpass('Master password: ')
	cipher = load_cipher(master)
	save_vault(cipher, {})
	print('Vault initialized')


def cmd_add(site: str, login: str):
	master = getpass.getpass('Master password: ')
	cipher = load_cipher(master)
	vault = load_vault(cipher)
	password = getpass.getpass('Password for {} ({}): '.format(site, login))
	vault[site] = {'login': login, 'password': password}
	save_vault(cipher, vault)
	print('Saved')


def cmd_get(site: str):
	master = getpass.getpass('Master password: ')
	cipher = load_cipher(master)
	vault = load_vault(cipher)
	rec = vault.get(site)
	if not rec:
		print('Not found'); return
	print(json.dumps(rec, ensure_ascii=False))


def cmd_list():
	master = getpass.getpass('Master password: ')
	cipher = load_cipher(master)
	vault = load_vault(cipher)
	print('\n'.join(sorted(vault.keys())))


def cmd_export(path: str):
	master = getpass.getpass('Master password: ')
	cipher = load_cipher(master)
	vault = load_vault(cipher)
	Path(path).write_text(json.dumps(vault, ensure_ascii=False, indent=2), encoding='utf-8')
	print('Exported to', path)


def cmd_import(path: str):
	master = getpass.getpass('Master password: ')
	cipher = load_cipher(master)
	vault = load_vault(cipher)
	incoming = json.loads(Path(path).read_text(encoding='utf-8'))
	vault.update(incoming)
	save_vault(cipher, vault)
	print('Imported from', path)


def main():
	print(AUTHOR)
	if len(sys.argv) < 2:
		usage(); return
	cmd = sys.argv[1]
	if cmd == 'init':
		cmd_init()
	elif cmd == 'add' and len(sys.argv) >= 4:
		cmd_add(sys.argv[2], sys.argv[3])
	elif cmd == 'get' and len(sys.argv) >= 3:
		cmd_get(sys.argv[2])
	elif cmd == 'list':
		cmd_list()
	elif cmd == 'export' and len(sys.argv) >= 3:
		cmd_export(sys.argv[2])
	elif cmd == 'import' and len(sys.argv) >= 3:
		cmd_import(sys.argv[2])
	else:
		usage()

if __name__ == '__main__':
	main()
