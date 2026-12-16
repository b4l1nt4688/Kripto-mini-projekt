from flask import Blueprint, request, jsonify, session
from storage.user_store import user_db
from crypto_engine.challenge_generator import generate_challenge
from crypto_engine.webauthn_service import (
    build_registration_options,
    validate_registration,
    build_authentication_options,
    validate_authentication,
    parse_credential_id,
)

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register/begin", methods=["POST"])
def register_begin():
    data = request.get_json() or {}
    username = data.get("username", "").strip()

    if not username:
        return jsonify({"error": "A felhasználónév megadása kötelező!"}), 400

    user = user_db.get_or_create_user(username, generate_challenge(16))
    options_json, challenge_b64, entropy = build_registration_options(
        username, user["id"], user["credentials"]
    )

    session["reg_challenge"] = challenge_b64
    session["reg_username"] = username
    session["last_entropy"] = entropy

    return options_json, 200, {"Content-Type": "application/json"}


@auth_bp.route("/register/complete", methods=["POST"])
def register_complete():
    username = session.get("reg_username")
    challenge_b64 = session.get("reg_challenge")

    if not username or not challenge_b64:
        return jsonify({"error": "Lejárt vagy érvénytelen regisztrációs munkamenet."}), 400

    try:
        cred_record = validate_registration(request.get_data(as_text=True), challenge_b64)
        user_db.add_credential(username, cred_record)
        session.pop("reg_challenge", None)

        return jsonify({
            "status": "SUCCESS",
            "message": f"PassKey kulcspár regisztrálva: {username}",
            "crypto_details": {
                "challenge_entropy_bits_per_byte": session.get("last_entropy"),
                "stored_public_key_hex": cred_record["public_key"].hex()[:56] + "...",
                "aaguid": cred_record["aaguid"],
                "device_type_level3": cred_record["credential_device_type"],
                "backed_up_level3": cred_record["credential_backed_up"],
            },
        })
    except Exception as exc:
        return jsonify({"error": f"Regisztrációs ellenőrzési hiba: {str(exc)}"}), 400


@auth_bp.route("/login/begin", methods=["POST"])
def login_begin():
    data = request.get_json() or {}
    username = data.get("username", "").strip()

    creds = []
    if username:
        user = user_db.get_user(username)
        if not user or not user["credentials"]:
            return jsonify({"error": "Nincs regisztrált PassKey ehhez a felhasználóhoz!"}), 404
        creds = user["credentials"]

    options_json, challenge_b64, entropy = build_authentication_options(creds)
    session["auth_challenge"] = challenge_b64
    session["last_entropy"] = entropy

    return options_json, 200, {"Content-Type": "application/json"}


@auth_bp.route("/login/complete", methods=["POST"])
def login_complete():
    challenge_b64 = session.get("auth_challenge")
    if not challenge_b64:
        return jsonify({"error": "Hiányzó hitelesítési kihívás (challenge)."}), 400

    raw_body = request.get_data(as_text=True)
    cred_id = parse_credential_id(raw_body)
    username, stored_cred = user_db.find_by_credential_id(cred_id)

    if not stored_cred:
        return jsonify({"error": "Ismeretlen Credential ID."}), 404

    try:
        old_count = stored_cred["sign_count"]
        new_count = validate_authentication(raw_body, challenge_b64, stored_cred)
        stored_cred["sign_count"] = new_count

        # Elmentjük az utolsó érvényes csomagot a támadások szimulálásához
        session["last_valid_assertion"] = raw_body
        session["last_used_challenge"] = challenge_b64
        session.pop("auth_challenge", None)

        return jsonify({
            "status": "AUTHENTICATED",
            "username": username,
            "crypto_details": {
                "algorithm": "ECDSA-P256 / SHA-256 (Public Key Signature)",
                "sign_count_transition": f"{old_count} -> {new_count}",
                "challenge_entropy": session.get("last_entropy"),
            },
        })
    except Exception as exc:
        return jsonify({"error": f"Digitális aláírás elutasítva: {str(exc)}"}), 401