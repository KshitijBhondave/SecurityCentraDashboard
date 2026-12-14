from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SelectField, TextAreaField, BooleanField, IntegerField
from wtforms.validators import DataRequired, Email, Length, EqualTo, ValidationError
from SecurityCentralDashboard.models import User

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])

class SetupForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=64)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])
    password2 = PasswordField('Confirm Password', validators=[
        DataRequired(), EqualTo('password', message='Passwords must match')
    ])
    
    def validate_username(self, username):
        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError('Username already exists.')
    
    def validate_email(self, email):
        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError('Email already registered.')

class UserForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=64)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[Length(min=6)])
    role = SelectField('Role', choices=[('analyst', 'Analyst'), ('admin', 'Admin')], validators=[DataRequired()])
    is_active = BooleanField('Active')

class AlertRuleForm(FlaskForm):
    name = StringField('Rule Name', validators=[DataRequired(), Length(max=100)])
    description = TextAreaField('Description')
    pattern = TextAreaField('Pattern/Rule', validators=[DataRequired()])
    severity = SelectField('Severity', choices=[
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
        ('critical', 'Critical')
    ], validators=[DataRequired()])
    is_active = BooleanField('Active', default=True)

class LogSearchForm(FlaskForm):
    search_term = StringField('Search Term')
    log_type = SelectField('Log Type', choices=[
        ('', 'All Types'),
        ('apache', 'Apache'),
        ('nginx', 'Nginx'),
        ('system', 'System')
    ])
    severity = SelectField('Severity', choices=[
        ('', 'All Severities'),
        ('info', 'Info'),
        ('warning', 'Warning'),
        ('error', 'Error'),
        ('critical', 'Critical')
    ])
    limit = IntegerField('Limit', default=100)
