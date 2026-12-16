from typing import Dict, Optional, Tuple, Any


class UserStore:
    """
    A szerveren kizárólag a felhasználói azonosító, a nyilvános kulcs (COSE formátum),
    a hitelesítő azonosítója (Credential ID) és az aláírás-számláló kerül tárolásra.
    Jelszó vagy titkos kulcs sosem tárolódik a szerveren.
    """

    def __init__(self) -> None:
        self._users: Dict[str, Dict[str, Any]] = {}

    def get_or_create_user(self, username: str, user_handle: bytes) -> Dict[str, Any]:
        if username not in self._users:
            self._users[username] = {
                "id": user_handle,
                "credentials": [],
            }
        return self._users[username]

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        return self._users.get(username)

    def add_credential(self, username: str, credential_record: dict) -> None:
        if username in self._users:
            self._users[username]["credentials"].append(credential_record)

    def find_by_credential_id(self, cred_id_bytes: bytes) -> Tuple[Optional[str], Optional[dict]]:
        for username, udata in self._users.items():
            for cred in udata["credentials"]:
                if cred["credential_id"] == cred_id_bytes:
                    return username, cred
        return None, None

    def export_public_state(self) -> list:
        """Visszaadja a szerveren tárolt nyilvános kulcsokat (nincs bennük érzékeny titok)."""
        result = []
        for username, udata in self._users.items():
            result.append({
                "username": username,
                "user_handle_hex": udata["id"].hex(),
                "passkeys": [
                    {
                        "credential_id_hex": c["credential_id"].hex()[:32] + "...",
                        "public_key_cose_hex": c["public_key"].hex()[:48] + "...",
                        "sign_count": c["sign_count"],
                        "aaguid": c["aaguid"],
                        "device_type_level3": c["credential_device_type"],
                        "backed_up_level3": c["credential_backed_up"],
                    }
                    for c in udata["credentials"]
                ],
            })
        return result


user_db = UserStore()