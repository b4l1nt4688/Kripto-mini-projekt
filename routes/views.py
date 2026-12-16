from flask import Blueprint, render_template
from config import Config

views_bp = Blueprint("views", __name__)


@views_bp.route("/")
def index():
    return render_template("index.html", rp_id=Config.RP_ID, origin=Config.ORIGIN)