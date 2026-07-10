from flask import Flask, render_template, request
import pickle
import pandas as pd

app = Flask(__name__)

model = pickle.load(open('model.pkl', 'rb'))

# Correct LabelEncoder mappings (alphabetical order — how sklearn encodes)
protocol_map = {'icmp': 0, 'tcp': 1, 'udp': 2}

service_map = {
    'IRC': 0, 'X11': 1, 'Z39_50': 2, 'aol': 3, 'auth': 4, 'bgp': 5,
    'courier': 6, 'csnet_ns': 7, 'ctf': 8, 'daytime': 9, 'discard': 10,
    'domain': 11, 'domain_u': 12, 'echo': 13, 'efs': 14, 'exec': 15,
    'finger': 16, 'ftp': 17, 'ftp_data': 18, 'gopher': 19, 'harvest': 20,
    'hostnames': 21, 'http': 22, 'http_2784': 23, 'http_443': 24,
    'http_8001': 25, 'imap4': 26, 'iso_tsap': 27, 'klogin': 28,
    'kshell': 29, 'ldap': 30, 'link': 31, 'login': 32, 'mtp': 33,
    'name': 34, 'netbios_dgm': 35, 'netbios_ns': 36, 'netbios_ssn': 37,
    'netstat': 38, 'nnsp': 39, 'nntp': 40, 'ntp_u': 41, 'other': 42,
    'pm_dump': 43, 'pop_2': 44, 'pop_3': 45, 'printer': 46, 'private': 47,
    'red_i': 48, 'remote_job': 49, 'rje': 50, 'shell': 51, 'smtp': 52,
    'sql_net': 53, 'ssh': 54, 'sunrpc': 55, 'supdup': 56, 'systat': 57,
    'telnet': 58, 'tftp_u': 59, 'tim_i': 60, 'time': 61, 'urh_i': 62,
    'urp_i': 63, 'uucp': 64, 'uucp_path': 65, 'vmnet': 66, 'whois': 67
}

flag_map = {
    'OTH': 0, 'REJ': 1, 'RSTO': 2, 'RSTOS0': 3, 'RSTR': 4,
    'S0': 5, 'S1': 6, 'S2': 7, 'S3': 8, 'SF': 9, 'SH': 10
}

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    duration      = float(request.form['duration'])
    protocol_type = protocol_map.get(request.form['protocol_type'], 1)   # default tcp
    service       = service_map.get(request.form['service'], 22)          # default http
    flag          = flag_map.get(request.form['flag'], 9)                 # default SF
    src_bytes     = float(request.form['src_bytes'])

    data = pd.DataFrame([[
        duration, protocol_type, service, flag, src_bytes
    ]], columns=['duration', 'protocol_type', 'service', 'flag', 'src_bytes'])

    prediction = model.predict(data)
    result = "Normal Traffic" if prediction[0] == 0 else "Attack Detected"

    return render_template('index.html', prediction_text=result)

if __name__ == "__main__":
    app.run(debug=True)