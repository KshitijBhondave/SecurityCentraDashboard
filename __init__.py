# SecurityCentralDashboard/__init__.py

from flask import Flask
from SecurityCentralDashboard.extensions import db

def create_app():
    app = Flask(__name__)

    # ✅ Load configuration
    app.config.from_object('SecurityCentralDashboard.config.Config')

    # ✅ Initialize extensions
    db.init_app(app)

    # ✅ Safely register blueprints without circular imports
    from .routes import routes
    app.register_blueprint(routes)

    return app
