import secrets


class Config:
    # 2. előadás: Kriptográfiailag biztonságos véletlen kulcs a session védelméhez
    SECRET_KEY = secrets.token_bytes(32)

    # WebAuthn Relying Party (RP) azonosítók - szigorú eredethez kötés (Origin-binding)
    RP_ID = "localhost"
    RP_NAME = "PassKey Auth – WebAuthn Level 3"
    ORIGIN = "http://localhost:5000"

    # Kihívás (Challenge) hossza: 32 bájt = 256 bit entrópia
    CHALLENGE_LENGTH = 32