from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField
from wtforms.validators import DataRequired, Email, Length, Regexp
from wtforms import PasswordField

class PeopleForm(FlaskForm):
    fname = StringField('First Name', validators=[
        DataRequired(), 
        Length(min=2, max=50), 
        Regexp('^[A-Za-z]+$', message="First name must contain only letters.")
    ])
    
    lname = StringField('Last Name', validators=[
        DataRequired(), 
        Length(min=2, max=50), 
        Regexp('^[A-Za-z]+$', message="Last name must contain only letters.")
    ])
    
    email = StringField('Email', validators=[DataRequired(), Email(message="Invalid email address.")])
    submit = SubmitField('Submit')

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(), 
        Length(min=2, max=20), 
        Regexp('^[A-Za-z0-9_]+$', message="Username must contain only letters, numbers, or underscores")
    ])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Sign Up')