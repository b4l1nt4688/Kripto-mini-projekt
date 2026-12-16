from flask import Flask
from config import Config
from routes.views import views_bp
from routes.auth_routes import auth_bp
from routes.attack_routes import attack_bp


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)

    app.register_blueprint(views_bp)
    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(attack_bp, url_prefix="/api/security")

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="localhost", port=5000, debug=True)