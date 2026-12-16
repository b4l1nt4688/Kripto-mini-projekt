from flask import Blueprint, jsonify, session
from webauthn import verify_authentication_response
from webauthn.helpers import base64url_to_bytes
from config import Config
from storage.user_store import user_db
from crypto_engine.challenge_generator import generate_challenge
from crypto_engine.webauthn_service import parse_credential_id

attack_bp = Blueprint("attacks", __name__)


@attack_bp.route("/phishing", methods=["POST"])
def simulate_phishing():
    """1. Támadás: Adathalász (Phishing) domain hamisítás szimulálása."""
    last_assertion = session.get("last_valid_assertion")
    last_challenge = session.get("last_used_challenge")
    if not last_assertion:
        return jsonify({"error": "Előbb jelentkezz be egyszer sikeresen!"}), 400

    cred_id = parse_credential_id(last_assertion)
    _, stored_cred = user_db.find_by_credential_id(cred_id)

    try:
        verify_authentication_response(
            credential=last_assertion,
            expected_challenge=base64url_to_bytes(last_challenge),
            expected_origin="https://hamis-bejelentkezes.com",
            expected_rp_id="hamis-bejelentkezes.com",
            credential_public_key=stored_cred["public_key"],
            credential_current_sign_count=0,
        )
        return jsonify({"status": "VULNERABLE"})
    except Exception as exc:
        return jsonify({
            "status": "ATTACK_BLOCKED",
            "attack_type": "Adathalász támadás (Origin-binding teszt)",
            "simulated_origin": "https://hamis-bejelentkezes.com",
            "crypto_error": str(exc),
            "defense": "A böngésző az aláírásba beleégette a valódi domain SHA-256 hash-ét, így a hamis oldalra irányított kérés érvénytelen.",
        })


@attack_bp.route("/replay", methods=["POST"])
def simulate_replay():
    """2. Támadás: Visszajátszásos (Replay) támadás szimulálása."""
    last_assertion = session.get("last_valid_assertion")
    if not last_assertion:
        return jsonify({"error": "Előbb jelentkezz be egyszer sikeresen!"}), 400

    cred_id = parse_credential_id(last_assertion)
    _, stored_cred = user_db.find_by_credential_id(cred_id)
    new_challenge = generate_challenge(Config.CHALLENGE_LENGTH)

    try:
        verify_authentication_response(
            credential=last_assertion,
            expected_challenge=new_challenge,
            expected_origin=Config.ORIGIN,
            expected_rp_id=Config.RP_ID,
            credential_public_key=stored_cred["public_key"],
            credential_current_sign_count=stored_cred["sign_count"],
        )
        return jsonify({"status": "VULNERABLE"})
    except Exception as exc:
        return jsonify({
            "status": "ATTACK_BLOCKED",
            "attack_type": "Visszajátszásos támadás (Replay Attack)",
            "crypto_error": str(exc),
            "defense": "A lehallgatott aláírás egy egyszer használatos, 256 bites CSPRNG kihívásra készült, amelyet a szerver már érvénytelenített.",
        })


@attack_bp.route("/server-leak", methods=["GET"])
def inspect_server_leak():
    """3. Támadás: Szerver adatbázis szivárgás szimulálása (Mit lát a támadó?)."""
    records = user_db.export_public_state()
    return jsonify({
        "scenario": "Szerver adatbázis kompromittálódása (Credential Theft teszt)",
        "leaked_database_contents": records,
        "security_analysis": "A támadó kizárólag nyilvános kulcsokat lát. Mivel nincs jelszó-hash (nincs mit feltörni brute-force-szal) és a titkos kulcs a felhasználó eszközén van, az ellopott adatokkal nem lehet belépni.",
    })