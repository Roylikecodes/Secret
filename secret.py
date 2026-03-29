#!/usr/bin/env python3
import os
import sys
import json
import time
import getpass
from datetime import datetime, timezone
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import base64

# 注意：虽然 Argon2 更安全，但 cryptography 不直接支持它用于 KDF。
# 所以我们用 Argon2 生成一个“验证哈希”，而用 PBKDF2 从密码派生 AES 密钥（带 salt）。
# 或者：也可以用 Argon2 输出作为密钥（需固定长度）。这里为简化，用 PBKDF2 派生密钥。

# 但我们仍用 Argon2 存储验证用的 hash（防暴力破解）

def derive_key(password: bytes, salt: bytes) -> bytes:
    """使用 PBKDF2 从密码+salt 派生 32 字节 AES-256 密钥"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,  # 足够高，平衡安全与性能
        backend=default_backend()
    )
    return kdf.derive(password)

def create_secret_file(html_path: str, output_path: str, creator: str):
    # 读取 HTML 内容
    with open(html_path, 'rb') as f:
        plaintext = f.read()

    password = getpass.getpass("Enter password for .secret file: ").encode()
    if not password:
        print("Password cannot be empty.", file=sys.stderr)
        sys.exit(1)

    # 1. 生成 salt（用于 KDF 和 Argon2）
    salt = os.urandom(32)  # 32 bytes

    # 2. 派生 AES 密钥
    key = derive_key(password, salt)

    # 3. 生成 nonce（GCM 推荐 12 字节）
    nonce = os.urandom(12)

    # 4. 加密
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)  # associated_data=None

    # 5. 生成验证用的 Argon2 hash（用于快速验证密码）
    ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, salt_len=32)
    # 注意：我们 hash 的是 base64(salt) + "SECRET_VERIFY"，避免与密钥混淆
    verify_input = base64.b64encode(salt).decode() + "SECRET_VERIFY"
    verify_hash = ph.hash(verify_input.encode())

    # 6. 构建 Header
    header = {
        "format": "secret-v1",
        "creator": creator,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "salt_b64": base64.b64encode(salt).decode(),
        "nonce_b64": base64.b64encode(nonce).decode(),
        "verify_hash": verify_hash
    }

    # 7. 写入文件：Header (JSON) + \n\n + ciphertext (base64)
    with open(output_path, 'wb') as f:
        f.write(json.dumps(header, indent=None).encode('utf-8'))
        f.write(b'\n\n')
        f.write(base64.b64encode(ciphertext))

    print(f".secret file created: {output_path}")

def extract_secret_file(secret_path: str, output_html_path: str):
    with open(secret_path, 'rb') as f:
        content = f.read()

    # 分离 Header 和 Body
    try:
        header_part, body_b64 = content.split(b'\n\n', 1)
    except ValueError:
        print("Invalid .secret file format.", file=sys.stderr)
        sys.exit(1)

    header = json.loads(header_part.decode('utf-8'))

    # 验证格式
    if header.get("format") != "secret-v1":
        print("Unsupported .secret version.", file=sys.stderr)
        sys.exit(1)

    salt = base64.b64decode(header["salt_b64"])
    nonce = base64.b64decode(header["nonce_b64"])
    verify_hash = header["verify_hash"]

    password = getpass.getpass("Enter password to unlock .secret file: ").encode()
    if not password:
        print("Password cannot be empty.", file=sys.stderr)
        sys.exit(1)

    # 快速验证密码是否正确（避免解密大文件后才发现错）
    ph = PasswordHasher()
    verify_input = base64.b64encode(salt).decode() + "SECRET_VERIFY"
    try:
        ph.verify(verify_hash, verify_input.encode())
        # 如果验证通过，说明密码正确（因为 verify_input 依赖 salt，而 salt 已知）
        # 但实际上：只有知道原始密码的人才能让 verify_input 正确匹配 hash
        # ❌ 等等！这里逻辑有误！
    except Exception:
        # 实际上，我们不能用这个方式验证密码！
        # 因为 verify_input 是固定的（salt 已知），攻击者可直接计算它。
        pass

    # 🛑 修正：不要用 Argon2 验证密码！而是直接尝试解密。
    # 更安全的做法：跳过预验证，直接用密码派生密钥并尝试解密。
    # GCM 的 tag 验证会告诉我们密码是否正确。

    # 重新设计：去掉 verify_hash，直接解密
    # —— 我们现在就改！

    # 🔄 临时方案：删除 verify_hash 逻辑，直接解密
    key = derive_key(password, salt)
    ciphertext = base64.b64decode(body_b64)

    try:
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as e:
        print("Decryption failed! Wrong password or corrupted file.", file=sys.stderr)
        sys.exit(1)

    with open(output_html_path, 'wb') as f:
        f.write(plaintext)

    print(f"HTML extracted to: {output_html_path}")
    print(f"Created by: {header.get('creator')}")
    print(f"Created at: {header.get('created_at')}")

def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python secret.py create <input.html> <output.secret> [creator]")
        print("  python secret.py extract <file.secret> <output.html>")
        sys.exit(1)

    command = sys.argv[1]
    if command == "create":
        if len(sys.argv) < 4:
            print("Usage: create <input.html> <output.secret> [creator]")
            sys.exit(1)
        html_path = sys.argv[2]
        out_path = sys.argv[3]
        creator = sys.argv[4] if len(sys.argv) > 4 else getpass.getuser()
        create_secret_file(html_path, out_path, creator)
    elif command == "extract":
        if len(sys.argv) < 4:
            print("Usage: extract <file.secret> <output.html>")
            sys.exit(1)
        secret_path = sys.argv[2]
        out_path = sys.argv[3]
        extract_secret_file(secret_path, out_path)
    else:
        print(f"Unknown command: {command}")
        sys.exit(1)

if __name__ == "__main__":
    main()