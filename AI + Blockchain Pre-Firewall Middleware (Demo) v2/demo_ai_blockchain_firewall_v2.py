import argparse, csv, json, time, hashlib, base64, os, ipaddress
from datetime import datetime

# ---------- helpers ----------
def sha256_hex(s): return hashlib.sha256(s.encode('utf-8')).hexdigest()
def now_ts(): return int(time.time())
def iso_now(): return datetime.utcnow().isoformat(timespec='seconds')+'Z'

def ip_family(ip: str, prefix=24) -> str:
    try:
        net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
        return str(net.network_address)+f"/{prefix}"
    except Exception:
        return "0.0.0.0/24"

# ---------- DEMO crypto (XOR) ----------
def kdf(seed: str, length: int=32) -> bytes:
    h = hashlib.sha256(seed.encode('utf-8')).digest()
    out = bytearray()
    while len(out) < length:
        h = hashlib.sha256(h).digest()
        out.extend(h)
    return bytes(out[:length])

def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

def encrypt_tier(plaintext: str, tier: str, seed: str) -> str:
    data = plaintext.encode('utf-8')
    if tier == "STD_ENCRYPT":
        key = kdf(seed, 8); ct = xor_bytes(data, key)
    elif tier == "MED_ENCRYPT":
        key = kdf(seed, 16); ct = xor_bytes(data, key)
    elif tier == "STRONG_ENCRYPT":
        key = kdf(seed, 24); ct = xor_bytes(data, key); ct = xor_bytes(ct, key[::-1])
    elif tier in ("HIGH_ENCRYPT","LOCKDOWN"):
        key = kdf(seed, 32); ct = xor_bytes(data, key); ct = xor_bytes(ct, key[::-1]); ct = xor_bytes(ct, kdf(seed+"extra", 32))
    else:
        key = kdf(seed, 8); ct = xor_bytes(data, key)
    return base64.b64encode(ct).decode('utf-8')

def decrypt_tier(cipher_b64: str, tier: str, seed: str) -> str:
    try: ct = base64.b64decode(cipher_b64.encode('utf-8'))
    except Exception: return "<invalid-cipher>"
    if tier == "STD_ENCRYPT":
        key = kdf(seed, 8); pt = xor_bytes(ct, key)
    elif tier == "MED_ENCRYPT":
        key = kdf(seed, 16); pt = xor_bytes(ct, key)
    elif tier == "STRONG_ENCRYPT":
        key = kdf(seed, 24); pt = xor_bytes(ct, key[::-1]); pt = xor_bytes(pt, key)
    elif tier in ("HIGH_ENCRYPT","LOCKDOWN"):
        key = kdf(seed, 32); pt = xor_bytes(ct, kdf(seed+"extra", 32)); pt = xor_bytes(pt, key[::-1]); pt = xor_bytes(pt, key)
    else:
        key = kdf(seed, 8); pt = xor_bytes(ct, key)
    try: return pt.decode('utf-8')
    except Exception: return "<decode-error>"

# ---------- mock “blockchain reads” ----------
def get_rep(ip_hash: str) -> dict:
    # deterministic pseudo reputation 0..99 from hash
    return {'rep_score': int(ip_hash[:6],16)%100, 'last_seen': now_ts(), 'reason_hash': '0x'+ip_hash[:16]}

def check_policy(country, data_class, purpose, category, risk) -> dict:
    obligations={'retain_days':365,'report_hours':24,'geo_allowed':['BD','EU','US']}
    # base tier/action by risk/category
    if risk>=80 or category in ('Lateral_Movement','Privilege_Escalation'):
        tier,action,allowed='HIGH_ENCRYPT','BLOCK',False
    elif risk>=70:
        tier,action,allowed='STRONG_ENCRYPT','QUARANTINE',True
    elif risk>=60:
        tier,action,allowed='MED_ENCRYPT','QUARANTINE',True
    elif risk>=40:
        tier,action,allowed='MED_ENCRYPT','RATE_LIMIT',True
    else:
        tier,action,allowed='STD_ENCRYPT','ALLOW',True
    # geo constraint
    if country not in obligations['geo_allowed'] and allowed:
        tier='MED_ENCRYPT'
        if action=='ALLOW': action='RATE_LIMIT'
    # data class stricter
    if data_class.upper()=='PII' and allowed and action!='BLOCK' and tier=='STD_ENCRYPT':
        tier='MED_ENCRYPT'
    return {'allowed':allowed,'action':action,'tier':tier,'obligations':obligations,'policy_id':f'{country}_{data_class}_{purpose}_v2'}

# ---------- history-aware escalation ----------
def load_history(hist_path: str) -> dict:
    hist={}
    if os.path.exists(hist_path):
        with open(hist_path,'r',encoding='utf-8') as f:
            for line in f:
                try:
                    rec=json.loads(line)
                    fam=rec.get('ip_family'); act=rec.get('final_action')
                    if fam:
                        s=hist.setdefault(fam, {"blocks":0,"quarantine":0})
                        if act=='BLOCK': s["blocks"]+=1
                        if act=='QUARANTINE': s["quarantine"]+=1
                except Exception: pass
    return hist

def escalate_by_history(base_tier: str, ipfam: str, history: dict, rep_score: int) -> str:
    order = ["STD_ENCRYPT","MED_ENCRYPT","STRONG_ENCRYPT","HIGH_ENCRYPT","LOCKDOWN"]
    idx = order.index(base_tier) if base_tier in order else 0
    fam_state = history.get(ipfam, {"blocks":0, "quarantine":0})
    if fam_state["blocks"] >= 1 or rep_score < 20:
        idx = min(idx+1, len(order)-1)
    if fam_state["blocks"] >= 2:
        idx = min(idx+2, len(order)-1)
    return order[idx]

def fuse_action(policy: dict, rep_score: int, risk: int, ipfam: str, history: dict) -> (str, str):
    # action
    if not policy['allowed']:
        action = 'BLOCK'
    elif risk>=80 or rep_score<20:
        action = 'QUARANTINE' if policy['action']!='BLOCK' else 'BLOCK'
    else:
        action = policy['action']
    # tier (may escalate)
    tier = escalate_by_history(policy['tier'], ipfam, history, rep_score)
    if tier == "LOCKDOWN":
        action = 'BLOCK'
    return action, tier

def read_rows(path):
    rows=[]
    if path.lower().endswith('.csv'):
        with open(path, newline='', encoding='utf-8') as f:
            for r in csv.DictReader(f): rows.append(r)
    else:
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line=line.strip()
                if line: rows.append(json.loads(line))
    return rows

def main():
    ap=argparse.ArgumentParser(description='AI+Blockchain+Adaptive Encryption Demo (v2)')
    ap.add_argument('--input', required=True)
    ap.add_argument('--outdir', default='.')
    ap.add_argument('--payload', default='Sensitive record: salary=1000; ssn=123-45-6789')
    a=ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)

    # output files
    onchain=a.outdir+'/decisionlog_onchain.jsonl'
    offchain=a.outdir+'/evidence_offchain.jsonl'
    decisions=a.outdir+'/decisions.csv'
    history_log=a.outdir+'/history.jsonl'
    for p in (onchain, offchain, decisions):
        try: os.remove(p)
        except FileNotFoundError: pass

    history = load_history(history_log)
    hdr=['src_ip','ip_family','risk_score','rep_score','category','country','data_class','final_action','enc_tier','policy_id']
    with open(decisions,'w',newline='',encoding='utf-8') as dcsv:
        w=csv.DictWriter(dcsv, fieldnames=hdr); w.writeheader()

        for r in read_rows(a.input):
            ip=str(r.get('src_ip','0.0.0.0'))
            risk=int(float(r.get('risk_score',0)))
            cat=str(r.get('category','Unknown'))
            country=(r.get('country') or 'BD')
            dclass=(r.get('data_class') or 'PII')
            purpose=(r.get('purpose') or 'read')

            fam = ip_family(ip, 24)
            ip_hash = sha256_hex(ip)
            rep = get_rep(ip_hash)  # mock “chain read”
            pol = check_policy(country, dclass, purpose, cat, risk)  # mock “chain read”
            action, tier = fuse_action(pol, rep['rep_score'], risk, fam, history)

            # encrypt/decrypt demo payload based on tier
            seed = ip_hash + fam
            cipher = encrypt_tier(a.payload, tier, seed)
            recovered = '<blocked>' if action=='BLOCK' or tier=='LOCKDOWN' else decrypt_tier(cipher, tier, seed)

            # full evidence (off-chain)
            evidence = {
                'ts': now_ts(),'iso_time': iso_now(),
                'src_ip': ip,'ip_hash': ip_hash,'ip_family': fam,
                'risk_score': risk,'category': cat,
                'country': country,'data_class': dclass,'purpose': purpose,
                'rep_score': rep['rep_score'],
                'policy': pol,'final_action': action,'enc_tier': tier,
                'cipher_preview': cipher[:60]+'...',
                'recovered_preview': recovered[:60],
                'model_version': r.get('model_version','ae_0.6_xgb_0.4')
            }
            ev_json=json.dumps(evidence, separators=(',',':'), sort_keys=True)
            ev_hash=sha256_hex(ev_json)

            # on-chain meta (tiny)
            meta={'decisionHash':ev_hash,'policyId':pol['policy_id'],
                  'severity': (2 if risk>=80 else (1 if risk>=60 else 0)),
                  'action': {'ALLOW':2,'RATE_LIMIT':1,'BLOCK':0,'QUARANTINE':3}[action],
                  'encTier': tier, 'modelVer': evidence['model_version'],
                  'approver':'auto-policy','ts':evidence['ts']}

            with open(onchain,'a',encoding='utf-8') as f: f.write(json.dumps({'meta':meta,'evidence_hash':ev_hash})+'\n')
            with open(offchain,'a',encoding='utf-8') as f: f.write(json.dumps(evidence)+'\n')
            w.writerow({'src_ip':ip,'ip_family':fam,'risk_score':risk,'rep_score':rep['rep_score'],'category':cat,'country':country,'data_class':dclass,'final_action':action,'enc_tier':tier,'policy_id':pol['policy_id']})

            # append to history so future runs escalate subnets that misbehave
            with open(history_log,'a',encoding='utf-8') as hf:
                hf.write(json.dumps({'ip_family':fam,'final_action':action})+'\n')

    print('[OK] v2 outputs written to', a.outdir)
    print(' - decisions.csv')
    print(' - decisionlog_onchain.jsonl')
    print(' - evidence_offchain.jsonl')
    print('Note: crypto here is DEMO-ONLY XOR. Replace with real KMS/HSM in prod.')

if __name__=='__main__':
    main()
