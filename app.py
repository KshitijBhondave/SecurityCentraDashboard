import os
import sys
import logging
from dotenv import load_dotenv
load_dotenv()
print("WEBHOOK URL LOADED:", os.getenv('DISCORD_WEBHOOK_URL', 'NOT FOUND'))
from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from SecurityCentralDashboard.extensions import db, login_manager

# Include root folder in path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Configure logging
logging.basicConfig(level=logging.DEBUG)

def create_app():
    app = Flask(__name__)
    app.secret_key = os.environ.get("SESSION_SECRET", "dev-secret-key-change-in-production")
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

    # ✅ Point to correct database inside /instance
    db_path = os.path.join(os.path.abspath(os.path.dirname(__file__)), 'instance', 'loganalyzer.db')
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_path}"
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "pool_recycle": 300,
        "pool_pre_ping": True,
    }

    # ✅ Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'routes.login'
    login_manager.login_message = 'Please log in to access this page.'

    @login_manager.user_loader
    def load_user(user_id):
        from SecurityCentralDashboard.models import User
        return db.session.get(User, int(user_id))

    # ✅ Register blueprints
    from SecurityCentralDashboard.routes import routes as routes_blueprint
    app.register_blueprint(routes_blueprint, url_prefix='/')

    return app

# Create app instance
app = create_app()

if __name__ == '__main__':
    print("🔍 Registered routes:")
    for rule in app.url_map.iter_rules():
        print(rule)

    app.run(debug=True)
