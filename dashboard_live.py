from flask import Flask, request, Response
from flask_socketio import SocketIO
from functools import wraps
import sqlite3, threading, time, json, os

app = Flask(__name__)
socketio = SocketIO(app, async_mode='threading', cors_allowed_origins='*')

DB = "/app/honeypot.db"
MODEL_LOG = "/tmp/ml_training_log.json"
WEAK = ["123","1234","password","admin","root","test","guest"]
DISCOVERY = ["ls","ls -la","pwd","whoami","id","uname","uname -a","hostname","ifconfig","ip a","ps","ps aux","w","uptime","free -m","df -h","env","history","crontab -l"]
C2 = ["wget","curl","nc","ncat"]
CRED = ["cat /etc/passwd","cat /etc/shadow"]

DASHBOARD_USERS = {
    "admin": "Honeypot2026!",
    "cem": "Atlas2026!"
}

def check_auth(username, password):
    return DASHBOARD_USERS.get(username) == password

def authenticate():
    return Response(
        '<html><body style="background:#0d1117;color:#c9d1d9;font-family:monospace;padding:40px">'
        '<h2 style="color:#f85149">Honeypot CTI Dashboard</h2>'
        '<p>Erisim icin kimlik dogrulamasi gerekli.</p>'
        '</body></html>',
        401,
        {'WWW-Authenticate': 'Basic realm="Honeypot CTI Dashboard"'}
    )

def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not check_auth(auth.username, auth.password):
            return authenticate()
        return f(*args, **kwargs)
    return decorated

def get_ml_stats():
    try:
        if os.path.exists(MODEL_LOG):
            with open(MODEL_LOG, 'r') as f:
                return json.load(f)
    except: pass
    return {"status":"Bekleniyor","train_count":0,"session_count":0,"anomaly_rate":0,"last_train":None}

def get_data():
    try:
        conn = sqlite3.connect(DB)
        cur = conn.cursor()

        cur.execute("SELECT session_id,timestamp,src_ip,username,password,protocol FROM sessions ORDER BY timestamp DESC LIMIT 20")
        sessions = [{"session_id":r[0],"timestamp":r[1],"src_ip":r[2],"username":r[3],"password":r[4],"protocol":r[5] if len(r)>5 else "Telnet"} for r in cur.fetchall()]

        cur.execute("SELECT timestamp,src_ip,command FROM commands WHERE command != '' ORDER BY timestamp DESC LIMIT 20")
        commands = [{"timestamp":r[0],"src_ip":r[1],"command":r[2]} for r in cur.fetchall()]

        cur.execute("SELECT COUNT(*) FROM sessions"); total = cur.fetchone()[0]
        cur.execute("SELECT COUNT(DISTINCT src_ip) FROM sessions"); unique = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM commands WHERE command != ''"); total_cmds = cur.fetchone()[0]
        cur.execute("SELECT timestamp FROM sessions ORDER BY timestamp DESC LIMIT 1")
        lt = cur.fetchone(); last_time = lt[0][11:19] if lt else "-"
        cur.execute("SELECT command,COUNT(*) as c FROM commands WHERE command != '' GROUP BY command ORDER BY c DESC LIMIT 8")
        top_cmds = [[r[0],r[1]] for r in cur.fetchall()]
        cur.execute("SELECT password,COUNT(*) as c FROM sessions GROUP BY password ORDER BY c DESC LIMIT 1")
        tp = cur.fetchone(); top_pass = tp[0] if tp else "-"
        disc = sum(1 for c in commands if c["command"] in DISCOVERY)
        c2 = sum(1 for c in commands if c["command"] in C2)
        cred = sum(1 for c in commands if c["command"] in CRED)
        weak = sum(1 for s in sessions if s["password"] in WEAK)

        try:
            cur.execute("SELECT session_id,score FROM threat_scores")
            scores = {r[0]:r[1] for r in cur.fetchall()}
        except:
            scores = {}

        cur.execute("SELECT strftime('%H',timestamp) as hour,COUNT(*) as cnt FROM sessions GROUP BY hour ORDER BY hour")
        hourly = cur.fetchall()
        cur.execute("SELECT src_ip,COUNT(*) as cnt FROM sessions GROUP BY src_ip ORDER BY cnt DESC LIMIT 10")
        top_ips = cur.fetchall()

        try:
            cur.execute("SELECT timestamp,src_ip,method,path,attacks,username,password FROM http_sessions ORDER BY timestamp DESC LIMIT 15")
            http_sessions = [{"timestamp":r[0],"src_ip":r[1],"method":r[2],"path":r[3],"attacks":r[4],"username":r[5],"password":r[6]} for r in cur.fetchall()]
            cur.execute("SELECT COUNT(*) FROM http_sessions"); http_total = cur.fetchone()[0]
            cur.execute("SELECT path,COUNT(*) as c FROM http_sessions GROUP BY path ORDER BY c DESC LIMIT 5")
            top_paths = [[r[0],r[1]] for r in cur.fetchall()]
        except:
            http_sessions = []; http_total = 0; top_paths = []

        try:
            cur.execute("SELECT timestamp,src_ip,username,password,commands,attempts FROM ftp_sessions ORDER BY timestamp DESC LIMIT 15")
            ftp_sessions = [{"timestamp":r[0],"src_ip":r[1],"username":r[2],"password":r[3],"commands":r[4],"attempts":r[5]} for r in cur.fetchall()]
            cur.execute("SELECT COUNT(*) FROM ftp_sessions"); ftp_total = cur.fetchone()[0]
            # SMTP
            cur.execute("SELECT timestamp,src_ip,mail_from,rcpt_to,subject,is_spam,spam_score FROM smtp_sessions ORDER BY timestamp DESC LIMIT 15")
            smtp_sessions = [{"timestamp":r[0],"src_ip":r[1],"mail_from":r[2],"rcpt_to":r[3],"subject":r[4],"is_spam":r[5],"spam_score":r[6]} for r in cur.fetchall()]
            cur.execute("SELECT COUNT(*) FROM smtp_sessions"); smtp_total = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM smtp_sessions WHERE is_spam=1"); smtp_spam = cur.fetchone()[0]
        except:
            ftp_sessions = []; ftp_total = 0
            smtp_sessions = []; smtp_total = 0; smtp_spam = 0

        try:
            cur.execute("SELECT session_id,is_anomaly,anomaly_score,prediction FROM ml_results")
            ml_data = {r[0]:{"is_anomaly":r[1],"score":r[2],"prediction":r[3]} for r in cur.fetchall()}
            cur.execute("SELECT COUNT(*) FROM ml_results WHERE is_anomaly=1"); anomaly_count = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM ml_results"); ml_total = cur.fetchone()[0]
            cur.execute("SELECT m.timestamp,m.src_ip,s.username,s.password,m.anomaly_score,m.prediction FROM ml_results m JOIN sessions s ON m.session_id=s.session_id WHERE m.is_anomaly=1 ORDER BY m.anomaly_score DESC LIMIT 10")
            top_anomalies = [{"timestamp":r[0],"src_ip":r[1],"username":r[2],"password":r[3],"score":r[4],"prediction":r[5]} for r in cur.fetchall()]
        except:
            ml_data = {}; anomaly_count = 0; ml_total = 0; top_anomalies = []

        try:
            cur.execute("SELECT timestamp,src_ip,trigger_rule,adaptation,description FROM adaptations_log ORDER BY timestamp DESC LIMIT 10")
            adaptations = [{"timestamp":r[0],"src_ip":r[1],"rule":r[2],"adaptation":r[3],"description":r[4]} for r in cur.fetchall()]
            cur.execute("SELECT COUNT(*) FROM adaptations_log"); adapt_total = cur.fetchone()[0]
            cur.execute("SELECT COUNT(DISTINCT src_ip) FROM attacker_profiles"); profiled_ips = cur.fetchone()[0]
            cur.execute("SELECT src_ip,behavior_type,adaptation_applied,threat_level,total_attempts FROM attacker_profiles ORDER BY total_attempts DESC LIMIT 10")
            profiles = [{"src_ip":r[0],"behavior":r[1],"adaptation":r[2],"threat":r[3],"attempts":r[4]} for r in cur.fetchall()]
        except:
            adaptations = []; adapt_total = 0; profiled_ips = 0; profiles = []

        # Feedback verileri
        try:
            cur.execute("SELECT COUNT(*) FROM threat_patterns"); pattern_total = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM threat_patterns WHERE pattern_type='password'"); pattern_passwords = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM threat_patterns WHERE pattern_type='command'"); pattern_commands = cur.fetchone()[0]
            cur.execute("SELECT pattern_value,frequency,threat_level FROM threat_patterns WHERE pattern_type='password' ORDER BY frequency DESC LIMIT 8")
            top_learned_passwords = [{"pwd":r[0],"cnt":r[1],"threat":r[2]} for r in cur.fetchall()]
            cur.execute("SELECT timestamp,event_type,description FROM feedback_log ORDER BY timestamp DESC LIMIT 8")
            feedback_events = [{"ts":r[0],"type":r[1],"desc":r[2]} for r in cur.fetchall()]
            cur.execute("SELECT pattern_value,frequency FROM threat_patterns WHERE pattern_type='command' ORDER BY frequency DESC LIMIT 8")
            top_learned_commands = [{"cmd":r[0],"cnt":r[1]} for r in cur.fetchall()]
        except:
            pattern_total = 0; pattern_passwords = 0; pattern_commands = 0
            top_learned_passwords = []; feedback_events = []; top_learned_commands = []


        # Karşı önlem istatistikleri
        try:
            from countermeasures import countermeasure_engine
            cm_stats = countermeasure_engine.get_stats()
        except:
            cm_stats = {"total":0,"blocks":0,"crashes":0,"active_blocks":0,"blocked_ips":[],"recent":[]}
        conn.close()
        ml_stats = get_ml_stats()

        return {
            "sessions":sessions,"commands":commands,"total":total,"unique_ips":unique,
            "total_cmds":total_cmds,"last_time":last_time,"top_cmds":top_cmds,
            "top_password":top_pass,"discovery":disc,"c2":c2,"cred_access":cred,
            "weak":weak,"scores":scores,"hourly":hourly,"top_ips":top_ips,
            "http_sessions":http_sessions,"http_total":http_total,"top_paths":top_paths,
            "ftp_sessions":ftp_sessions,"ftp_total":ftp_total,
            "smtp_sessions":smtp_sessions,"smtp_total":smtp_total,"smtp_spam":smtp_spam,
            "ml_data":ml_data,"anomaly_count":anomaly_count,
            "ml_total":ml_total,"top_anomalies":top_anomalies,
            "ml_stats":ml_stats,
            "adaptations":adaptations,"adapt_total":adapt_total,
            "profiled_ips":profiled_ips,"profiles":profiles,
            "pattern_total":pattern_total,"pattern_passwords":pattern_passwords,
            "pattern_commands":pattern_commands,
            "top_learned_passwords":top_learned_passwords,
            "feedback_events":feedback_events,
            "top_learned_commands":top_learned_commands,
            "cm_stats":cm_stats,
        }
    except Exception as e:
        print(f"DB Hata: {e}")
        return {
            "sessions":[],"commands":[],"total":0,"unique_ips":0,"total_cmds":0,
            "last_time":"-","top_cmds":[],"top_password":"-","discovery":0,
            "c2":0,"cred_access":0,"weak":0,"scores":{},"hourly":[],"top_ips":[],
            "http_sessions":[],"http_total":0,"top_paths":[],
            "ftp_sessions":[],"ftp_total":0,
            "smtp_sessions":[],"smtp_total":0,"smtp_spam":0,
            "ml_data":{},"anomaly_count":0,"ml_total":0,"top_anomalies":[],
            "ml_stats":{"status":"Hata","train_count":0,"session_count":0,"anomaly_rate":0},
            "adaptations":[],"adapt_total":0,"profiled_ips":0,"profiles":[],
            "pattern_total":0,"pattern_passwords":0,"pattern_commands":0,
            "top_learned_passwords":[],"feedback_events":[],"top_learned_commands":[],
            "cm_stats":{"total":0,"blocks":0,"crashes":0,"active_blocks":0,"blocked_ips":[],"recent":[]}
        }

def background_push():
    while True:
        socketio.emit('update', get_data())
        time.sleep(2)

@app.route('/')
@requires_auth
def index():
    return open('/app/template.html').read()

@app.route('/map')
@requires_auth
def attack_map():
    try:
        return open('/home/vboxuser/honeypot/attack_map.html').read()
    except:
        return "<p style='color:white;background:#0d1117;padding:20px'>Harita olusturulmadi.</p>"

if __name__ == '__main__':
    t = threading.Thread(target=background_push, daemon=True)
    t.start()
    print("[*] Dashboard: http://localhost:5000")
    print("[*] Kullanici: admin / Honeypot2026!")
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)
