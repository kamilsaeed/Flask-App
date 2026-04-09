from flask import Flask, render_template, request, redirect, session, abort
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
from forms import PeopleForm, RegistrationForm
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import os
from dotenv import load_dotenv
from werkzeug.utils import secure_filename
from functools import wraps

load_dotenv()

app = Flask(__name__)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

Talisman(app, force_https=False, content_security_policy=None) 

app.secret_key = os.getenv('FLASK_SECRET_KEY')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')

app.config.update(
    SESSION_COOKIE_SECURE=True,  
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax', 
)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(250), nullable=False) 
    is_admin = db.Column(db.Boolean, default=False)

class FirstApp(db.Model):
    sno = db.Column(db.Integer, primary_key=True, autoincrement=True)
    fname = db.Column(db.String(100), nullable=False)
    lname = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(200), nullable=False)

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data

        hashed_pw = generate_password_hash(password, method='pbkdf2:sha256')
        
        new_user = User(username=username, password=hashed_pw)
        db.session.add(new_user)
        db.session.commit()
        return redirect('/login')
        
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = User.query.filter_by(username=username).first()
        
        if user and check_password_hash(user.password, password):
            session['user'] = user.username
            return redirect('/') 
            
        error = "Invalid username or password."
        
    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect('/login')

@app.route('/', methods=['GET', 'POST'])
def hello_world():
    if 'user' not in session:
        return redirect('/login')

    form = PeopleForm()
    
    if form.validate_on_submit():
        firstapp = FirstApp(fname=form.fname.data, lname=form.lname.data, email=form.email.data)
        db.session.add(firstapp)
        db.session.commit()
        return redirect('/')
            
    allpeople = FirstApp.query.all()
    return render_template('index.html', allpeople=allpeople, form=form)

@app.route('/update/<int:sno>', methods=['GET', 'POST'])
def update(sno):
    if 'user' not in session:
        return redirect('/login')
        
    if request.method == 'POST':
        fname = request.form.get('fname')
        lname = request.form.get('lname')
        email = request.form.get('email')
        
        if fname and lname and email:
            allpeople = FirstApp.query.filter_by(sno=sno).first()
            allpeople.fname = fname
            allpeople.lname = lname
            allpeople.email = email
            db.session.add(allpeople)
            db.session.commit()
            return redirect('/')

    allpeople = FirstApp.query.filter_by(sno=sno).first()
    return render_template('update.html', allpeople=allpeople)

@app.route('/delete/<int:sno>', methods=['POST'])
def delete(sno):
    if 'user' not in session:
        return redirect('/login')
        
    allpeople = FirstApp.query.filter_by(sno=sno).first()
    if allpeople:
        db.session.delete(allpeople)
        db.session.commit()
    return redirect("/")

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect('/login')

        user = User.query.filter_by(username=session['user']).first()

        if not user or not user.is_admin:
            abort(403) 
        return f(*args, **kwargs)
    return decorated_function

@app.route('/admin')
@admin_required
def admin_panel():
    return "<h2>Welcome Admin!</h2> <p>Secure: Only verified admins can see this.</p>"

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_server_error(e):
    return render_template('500.html'), 500

app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/upload', methods=['POST'])
@csrf.exempt 
def upload_file():
    file = request.files['file']
    
    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename) 
        
        print("\n--- INCOMING UPLOAD ---")
        print(f"Safe! Sanitized filename is: {filename}\n")
        
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        
        return "Secure upload successful!"
        
    return "Invalid file type."

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=False, port=5001)