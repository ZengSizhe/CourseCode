from flask import Flask, render_template, request, redirect, session, jsonify, url_for
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
from phe import paillier  # 导入Paillier加密库
import uuid  # 用于生成唯一文件名
import json
import pickle
from datetime import datetime, timedelta  # 新增加timedelta用于时间计算

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///voting.db'
app.config['SECRET_KEY'] = os.urandom(24)
# 配置设置上传文件夹和允许的文件类型
app.config['UPLOAD_FOLDER'] = 'static/candidate_photos'
app.config['ALLOWED_EXTENSIONS'] = {'png', 'jpg', 'jpeg', 'gif'}
# 登录失败限制配置
app.config['MAX_FAILED_ATTEMPTS'] = 5  # 最大失败次数
app.config['LOCKOUT_DURATION'] = 10  # 锁定时间（分钟）

db = SQLAlchemy(app)

# 确保上传文件夹存在
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)


# 检查文件是否允许上传
def allowed_file(filename):
    return '.' in filename and \
        filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']


# 模型定义
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), nullable=False)  # 'admin' 或 'voter'
    has_voted = db.Column(db.Boolean, default=False)
    # 登录失败次数限制相关字段
    failed_login_attempts = db.Column(db.Integer, default=0)
    lockout_until = db.Column(db.DateTime)


class Candidate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    bio = db.Column(db.Text, nullable=True)  # 候选人简介
    photo = db.Column(db.String(255), nullable=True)  # 照片路径


class Vote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    voter_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey('candidate.id'), nullable=False)
    encrypted_vote = db.Column(db.Text)  # 存储加密后的投票(JSON格式)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)  # 投票时间戳


class VotingTally(db.Model):
    """用于存储加密状态下的计票结果"""
    id = db.Column(db.Integer, primary_key=True)
    candidate_id = db.Column(db.Integer, db.ForeignKey('candidate.id'), nullable=False)
    encrypted_sum = db.Column(db.Text)  # 加密的累计票数(JSON格式)
    vote_count = db.Column(db.Integer, default=0)  # 明文票数计数，用于验证

    # 确保每个候选人只有一条计票记录
    __table_args__ = (db.UniqueConstraint('candidate_id', name='unique_candidate_tally'),)


# 密钥管理和加密功能
# 密钥持久化存储路径
KEYS_FILE = 'encryption_keys.pkl'


# 加载或生成密钥对
def load_or_generate_keys():
    try:
        # 尝试加载已存在的密钥
        with open(KEYS_FILE, 'rb') as f:
            keys = pickle.load(f)
            public_key = keys['public_key']
            private_key = keys['private_key']
    except (FileNotFoundError, pickle.PickleError):
        # 生成新的密钥对
        public_key, private_key = paillier.generate_paillier_keypair(n_length=2048)  # 增加密钥长度提高安全性
        # 保存密钥对
        with open(KEYS_FILE, 'wb') as f:
            pickle.dump({
                'public_key': public_key,
                'private_key': private_key
            }, f)
    return public_key, private_key


# 加载或生成密钥
public_key, private_key = load_or_generate_keys()

# 创建加密字典供后续使用
encryption = {
    'public_key': public_key,
    'private_key': private_key
}


# 加密函数 - 返回可序列化的字典
def encrypt_vote(value):
    if not isinstance(value, int):
        raise ValueError("投票值必须为整数")

    encrypted = public_key.encrypt(value)
    # 返回可序列化的加密对象信息
    return {
        'ciphertext': int(encrypted.ciphertext()),
        'exponent': encrypted.exponent,
        'public_key_n': public_key.n  # 包含公钥信息用于验证
    }


# 解密函数
def decrypt_vote(encrypted_data):
    # 验证加密数据是否包含必要字段
    required_fields = ['ciphertext', 'exponent', 'public_key_n']
    if not all(field in encrypted_data for field in required_fields):
        raise ValueError("无效的加密数据格式")

    # 验证公钥是否匹配
    if encrypted_data['public_key_n'] != public_key.n:
        raise ValueError("加密数据的公钥不匹配")

    encrypted = paillier.EncryptedNumber(
        public_key,
        encrypted_data['ciphertext'],
        encrypted_data['exponent']
    )
    return private_key.decrypt(encrypted)


# 同态加法函数 - 用于加密状态下计票
def homomorphic_add(encrypted_sum, new_encrypted_vote):
    # 验证输入数据有效性
    if encrypted_sum is not None:
        for field in ['ciphertext', 'exponent', 'public_key_n']:
            if field not in encrypted_sum or field not in new_encrypted_vote:
                raise ValueError("加密数据格式不正确")

        if encrypted_sum['public_key_n'] != new_encrypted_vote['public_key_n']:
            raise ValueError("公钥不匹配，无法进行同态加法")

    # 如果是首次添加，直接返回新的加密投票
    if encrypted_sum is None:
        return new_encrypted_vote.copy()

    # 同态加法
    sum_ciphertext = encrypted_sum['ciphertext'] * new_encrypted_vote['ciphertext']
    sum_exponent = encrypted_sum['exponent'] + new_encrypted_vote['exponent']

    return {
        'ciphertext': int(sum_ciphertext),
        'exponent': sum_exponent,
        'public_key_n': encrypted_sum['public_key_n']
    }


# 初始化计票记录
def initialize_tallies():
    """确保每个候选人都有对应的计票记录"""
    candidates = Candidate.query.all()
    for candidate in candidates:
        tally = VotingTally.query.filter_by(candidate_id=candidate.id).first()
        if not tally:
            new_tally = VotingTally(
                candidate_id=candidate.id,
                encrypted_sum=json.dumps(None),
                vote_count=0
            )
            db.session.add(new_tally)
    db.session.commit()


# 路由
@app.route('/')
def index():
    # 未登录用户显示登录/注册界面
    if 'user_id' not in session:
        return render_template('login.html', info="请登录以继续")
    # 已登录用户根据角色跳转
    elif session.get('role') == 'admin':
        return redirect('/admin/dashboard')
    else:
        return redirect('/voter/dashboard')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()

        # 检查用户是否存在
        if not user:
            return render_template('login.html', error='用户名或密码错误')

        # 检查账户是否被锁定
        now = datetime.utcnow()
        if user.lockout_until and now < user.lockout_until:
            remaining_time = int((user.lockout_until - now).total_seconds() / 60)
            return render_template('login.html',
                                   error=f'账户已临时锁定，请{remaining_time}分钟后再试')

        # 验证密码
        if check_password_hash(user.password_hash, password):
            # 登录成功，重置失败次数
            user.failed_login_attempts = 0
            user.lockout_until = None
            db.session.commit()

            session['user_id'] = user.id
            session['role'] = user.role
            if user.role == 'admin':
                return redirect('/admin/dashboard')
            else:
                return redirect('/voter/dashboard')
        else:
            # 密码错误，增加失败次数
            user.failed_login_attempts += 1

            # 检查是否达到最大失败次数
            if user.failed_login_attempts >= app.config['MAX_FAILED_ATTEMPTS']:
                user.lockout_until = now + timedelta(minutes=app.config['LOCKOUT_DURATION'])

            db.session.commit()
            return render_template('login.html', error='用户名或密码错误')

    # 如果已登录，跳转到相应的仪表板
    if 'user_id' in session:
        if session.get('role') == 'admin':
            return redirect('/admin/dashboard')
        else:
            return redirect('/voter/dashboard')

    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # 检查用户名是否已存在
        if User.query.filter_by(username=username).first():
            return render_template('register.html', error='用户名已存在')

        # 创建新用户（默认为选民角色）
        new_user = User(
            username=username,
            password_hash=generate_password_hash(password),
            role='voter',  # 注册用户默认为选民
            failed_login_attempts=0  # 初始化失败次数
        )

        db.session.add(new_user)
        db.session.commit()

        # 注册成功后跳转到登录页
        return redirect('/login')

    return render_template('register.html')


@app.route('/logout')
def logout():
    session.pop('user_id', None)
    session.pop('role', None)
    return redirect('/login')


# 管理员路由
@app.route('/admin/dashboard')
def admin_dashboard():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect('/login')

    candidates = Candidate.query.all()
    voters = User.query.filter_by(role='voter').all()
    total_voters = len(voters)
    voted_count = User.query.filter_by(role='voter', has_voted=True).count()

    return render_template('admin_dashboard.html',
                           candidates=candidates,
                           total_voters=total_voters,
                           voted_count=voted_count)


@app.route('/admin/add_candidate', methods=['GET', 'POST'])
def add_candidate():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect('/login')

    if request.method == 'POST':
        name = request.form['name']
        bio = request.form['bio']
        photo = None

        # 处理文件上传
        if 'photo' in request.files:
            file = request.files['photo']
            if file and allowed_file(file.filename):
                # 生成唯一文件名
                filename = f"{uuid.uuid4()}_{secure_filename(file.filename)}"
                filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                file.save(filepath)
                photo = filename  # 只保存文件名，不保存完整路径

        if name:
            new_candidate = Candidate(
                name=name,
                bio=bio,
                photo=photo
            )
            db.session.add(new_candidate)
            db.session.commit()

            # 为新候选人创建计票记录
            new_tally = VotingTally(
                candidate_id=new_candidate.id,
                encrypted_sum=json.dumps(None),
                vote_count=0
            )
            db.session.add(new_tally)
            db.session.commit()

            return redirect('/admin/dashboard')

    return render_template('add_candidate.html')


@app.route('/admin/edit_candidate/<int:id>', methods=['GET', 'POST'])
def edit_candidate(id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect('/login')

    candidate = Candidate.query.get_or_404(id)

    if request.method == 'POST':
        candidate.name = request.form['name']
        candidate.bio = request.form['bio']

        # 处理新照片上传
        if 'photo' in request.files:
            file = request.files['photo']
            if file and allowed_file(file.filename):
                # 删除旧照片
                if candidate.photo:
                    old_path = os.path.join(app.config['UPLOAD_FOLDER'], candidate.photo)
                    if os.path.exists(old_path):
                        os.remove(old_path)

                # 保存新照片
                filename = f"{uuid.uuid4()}_{secure_filename(file.filename)}"
                filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                file.save(filepath)
                candidate.photo = filename

        db.session.commit()
        return redirect('/admin/dashboard')

    return render_template('edit_candidate.html', candidate=candidate)


@app.route('/admin/delete_candidate/<int:id>', methods=['POST'])
def delete_candidate(id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect('/login')

    candidate = Candidate.query.get_or_404(id)

    # 删除关联的投票记录
    Vote.query.filter_by(candidate_id=id).delete()
    # 删除计票记录
    VotingTally.query.filter_by(candidate_id=id).delete()

    # 删除照片文件
    if candidate.photo:
        photo_path = os.path.join(app.config['UPLOAD_FOLDER'], candidate.photo)
        if os.path.exists(photo_path):
            os.remove(photo_path)

    db.session.delete(candidate)
    db.session.commit()
    return redirect('/admin/dashboard')


@app.route('/admin/setup_voters', methods=['POST'])
def setup_voters():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect('/login')

    voter_count = int(request.form.get('voter_count', 0))

    # 批量创建新选民（保留原有选民）
    existing_voters = User.query.filter_by(role='voter').count()
    for i in range(existing_voters + 1, existing_voters + voter_count + 1):
        username = f'voter{i}'
        password_hash = generate_password_hash('password')
        voter = User(
            username=username,
            password_hash=password_hash,
            role='voter',
            failed_login_attempts=0  # 初始化失败次数
        )
        db.session.add(voter)

    db.session.commit()
    return redirect('/admin/dashboard')


@app.route('/admin/tally_votes')
def tally_votes():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect('/login')

    # 初始化计票记录
    initialize_tallies()

    # 获取所有候选人的计票记录
    tallies = {t.candidate_id: t for t in VotingTally.query.all()}

    # 按候选人分组统计所有投票
    for candidate_id, tally in tallies.items():
        # 获取该候选人的所有投票（按时间升序，确保顺序统计）
        candidate_votes = Vote.query.filter_by(candidate_id=candidate_id).order_by(Vote.timestamp.asc()).all()

        # 重置计票（避免重复统计）
        current_sum = None
        valid_count = 0

        # 重新计算所有投票
        for vote in candidate_votes:
            try:
                encrypted_vote = json.loads(vote.encrypted_vote)
                current_sum = homomorphic_add(current_sum, encrypted_vote)
                valid_count += 1
            except Exception as e:
                app.logger.error(f"处理投票 {vote.id} 时出错: {str(e)}")

        # 更新计票记录
        tally.encrypted_sum = json.dumps(current_sum)
        tally.vote_count = valid_count

    db.session.commit()
    return redirect('/admin/results')


@app.route('/admin/results')
def admin_results():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect('/login')

    candidates = Candidate.query.all()
    results = []
    total_votes = 0  # 先统计总票数

    # 第一步：收集所有候选人的票数
    candidate_votes = []
    for candidate in candidates:
        tally = VotingTally.query.filter_by(candidate_id=candidate.id).first()
        if not tally:
            candidate_votes.append((candidate, 0))
            continue

        try:
            encrypted_sum_data = json.loads(tally.encrypted_sum)
            votes = decrypt_vote(encrypted_sum_data) if encrypted_sum_data else 0
            candidate_votes.append((candidate, votes))
            total_votes += votes  # 累加总票数
        except Exception as e:
            app.logger.error(f"解密错误: {str(e)}")
            candidate_votes.append((candidate, 0))

    # 第二步：计算百分比（确保总票数正确后再计算）
    for candidate, votes in candidate_votes:
        percentage = f"{(votes / total_votes * 100) if total_votes > 0 else 0:.2f}%"
        results.append({
            'name': candidate.name,
            'votes': votes,
            'percentage': percentage
        })

    return render_template('admin_results.html', results=results, total_votes=total_votes)


# 选民路由
@app.route('/voter/dashboard')
def voter_dashboard():
    if 'user_id' not in session or session.get('role') != 'voter':
        return redirect('/login')

    user = User.query.get(session['user_id'])
    candidates = Candidate.query.all()

    return render_template('voter_dashboard.html',
                           candidates=candidates,
                           has_voted=user.has_voted)


@app.route('/voter/vote', methods=['POST'])
def cast_vote():
    if 'user_id' not in session or session.get('role') != 'voter':
        return jsonify({'status': 'error', 'message': '未授权访问'})

    user_id = session['user_id']
    user = User.query.get(user_id)

    # 检查是否已投票
    if user.has_voted:
        return jsonify({'status': 'error', 'message': '您已投票，不能重复投票'})

    # 获取候选人ID
    candidate_id = request.form.get('candidate_id')
    if not candidate_id:
        return jsonify({'status': 'error', 'message': '请选择候选人'})

    try:
        candidate_id = int(candidate_id)
        candidate = Candidate.query.get(candidate_id)
        if not candidate:
            return jsonify({'status': 'error', 'message': '候选人不存在'})
    except ValueError:
        return jsonify({'status': 'error', 'message': '无效的候选人ID'})

    try:
        # 加密投票 (1票)
        encrypted = encrypt_vote(1)
        encrypted_str = json.dumps(encrypted)

        # 创建投票记录
        new_vote = Vote(
            voter_id=user_id,
            candidate_id=candidate_id,
            encrypted_vote=encrypted_str
        )

        # 更新用户投票状态
        user.has_voted = True

        db.session.add(new_vote)
        db.session.commit()

        return jsonify({'status': 'success', 'message': '投票成功'})
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"投票错误: {str(e)}")
        return jsonify({'status': 'error', 'message': '投票过程中发生错误'})


@app.route('/voter/results')
def voter_results():
    if 'user_id' not in session or session.get('role') != 'voter':
        return redirect('/login')

    user = User.query.get(session['user_id'])
    # 只有已投票的用户才能查看结果
    if not user.has_voted:
        return redirect('/voter/dashboard')

    # 获取所有候选人及其计票结果
    candidates = Candidate.query.all()
    results = []
    total_votes = 0

    for candidate in candidates:
        tally = VotingTally.query.filter_by(candidate_id=candidate.id).first()
        if not tally:
            continue

        try:
            # 解密计票结果
            encrypted_sum_data = json.loads(tally.encrypted_sum)
            if encrypted_sum_data:
                votes = decrypt_vote(encrypted_sum_data)
                total_votes += votes
                results.append({
                    'name': candidate.name,
                    'votes': votes,
                    'percentage': f"{(votes / total_votes * 100) if total_votes > 0 else 0:.2f}%"
                })
        except Exception as e:
            app.logger.error(f"解密错误: {str(e)}")
            results.append({
                'name': candidate.name,
                'votes': 0,
                'percentage': "0.00%"
            })

    # 按得票数排序
    results.sort(key=lambda x: x['votes'], reverse=True)

    return render_template('results.html', results=results, total_votes=total_votes)


# 初始化数据库
with app.app_context():
    db.create_all()
    # 检查是否有管理员用户，如果没有则创建一个默认管理员
    if not User.query.filter_by(role='admin').first():
        admin = User(
            username='admin',
            password_hash=generate_password_hash('admin123'),
            role='admin',
            failed_login_attempts=0  # 初始化失败次数
        )
        db.session.add(admin)
        db.session.commit()
    # 初始化计票记录
    initialize_tallies()

if __name__ == '__main__':
    app.run(debug=True)
