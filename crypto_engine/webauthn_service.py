import json
from webauthn import (
    generate_registration_options,
    verify_registration_response,
    generate_authentication_options,
    verify_authentication_response,
    options_to_json,
)
from webauthn.helpers import bytes_to_base64url, base64url_to_bytes
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
    ResidentKeyRequirement,
    PublicKeyCredentialDescriptor,
)
from config import Config
from crypto_engine.challenge_generator import generate_challenge, measure_entropy


def build_registration_options(username: str, user_id: bytes, existing_creds: list) -> tuple:
    """Létrehozza a PassKey regisztrációs kihívást (NIST SP 800-63B-4 és WebAuthn Level 3)."""
    exclude_creds = [PublicKeyCredentialDescriptor(id=c["credential_id"]) for c in existing_creds]
    challenge = generate_challenge(Config.CHALLENGE_LENGTH)

    options = generate_registration_options(
        rp_id=Config.RP_ID,
        rp_name=Config.RP_NAME,
        user_id=user_id,
        user_name=username,
        user_display_name=username,
        challenge=challenge,
        exclude_credentials=exclude_creds,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    return options_to_json(options), bytes_to_base64url(challenge), measure_entropy(challenge)


def validate_registration(raw_credential_json: str, expected_challenge_b64: str) -> dict:
    """Ellenőrzi az eszköz által küldött aláírást, origin-t és SHA-256 rpId hash-t."""
    verification = verify_registration_response(
        credential=raw_credential_json,
        expected_challenge=base64url_to_bytes(expected_challenge_b64),
        expected_origin=Config.ORIGIN,
        expected_rp_id=Config.RP_ID,
    )
    return {
        "credential_id": verification.credential_id,
        "public_key": verification.credential_public_key,
        "sign_count": verification.sign_count,
        "aaguid": str(verification.aaguid),
        "credential_device_type": str(verification.credential_device_type),
        "credential_backed_up": verification.credential_backed_up,
    }


def build_authentication_options(existing_creds: list) -> tuple:
    """Létrehozza a bejelentkezési kihívást (Challenge-Response)."""
    allow_creds = [PublicKeyCredentialDescriptor(id=c["credential_id"]) for c in existing_creds]
    challenge = generate_challenge(Config.CHALLENGE_LENGTH)

    options = generate_authentication_options(
        rp_id=Config.RP_ID,
        challenge=challenge,
        allow_credentials=allow_creds,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    return options_to_json(options), bytes_to_base64url(challenge), measure_entropy(challenge)


def validate_authentication(raw_assertion_json: str, expected_challenge_b64: str, stored_cred: dict) -> int:
    """Ellenőrzi a digitális aláírást a tárolt nyilvános kulccsal."""
    verification = verify_authentication_response(
        credential=raw_assertion_json,
        expected_challenge=base64url_to_bytes(expected_challenge_b64),
        expected_origin=Config.ORIGIN,
        expected_rp_id=Config.RP_ID,
        credential_public_key=stored_cred["public_key"],
        credential_current_sign_count=stored_cred["sign_count"],
    )
    return verification.new_sign_count


def parse_credential_id(raw_json: str) -> bytes:
    return base64url_to_bytes(json.loads(raw_json)["id"])